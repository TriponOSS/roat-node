use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use xsro_rs::{EnvelopeV3, ReplayStore, SignerPublic};

use crate::identity::{derive_userid, now_ms, signer_mailbox_token, ContactCard, Identity, Result};
use crate::proto::{send_req, ClientReq, RelayNode, RelayResp};
use crate::state::{
    new_local_id, AppState, Contact, FileData, FriendRequest, GroupDescriptor, GroupMember,
    GroupState, HistoryMsg, InviteCode, OutboxEntry, MAX_INVITE_NODES,
};

/// Exponential backoff after a failed delivery: 8s * 2^attempts capped at
/// 15min, plus deterministic jitter (0..1000ms) derived from the entry id.
fn outbox_next_attempt(attempts: u32, id: &str) -> u64 {
    let mut h = Sha256::new();
    h.update(id.as_bytes());
    let d = h.finalize();
    let jitter = ((d[0] as u64) << 8 | d[1] as u64) % 1000;
    let shift = attempts.min(10);
    let backoff = (8000u64 << shift).min(15 * 60 * 1000);
    now_ms() + backoff + jitter
}

struct StateReplay {
    set: HashSet<String>,
}
impl ReplayStore for StateReplay {
    fn claim(&mut self, message_id: &str) -> bool {
        self.set.insert(message_id.to_string())
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Inner {
    v: u32,
    kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ts: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ack_for: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    descriptor: Option<GroupDescriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reply_to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reply_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reply_body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    forward_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    file: Option<FileData>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    emoji: Option<String>,
    /// Shared id across group fan-out copies so acks/receipts/edits match
    /// the sender's single history entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client_msg_id: Option<String>,
    /// User IDs @-mentioned in `body` (highlight + notify on the receiving side).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mentions: Option<Vec<String>>,
    /// Sender's contact card, carried by `friend_request` messages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    card: Option<ContactCard>,
    /// Server descriptor, carried by `rack_invite`/`rack_update` messages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server: Option<crate::state::ServerDescriptor>,
    /// Server id for `rack_leave` messages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server_id: Option<String>,
}

impl Inner {
    fn new(kind: &str) -> Self {
        Self {
            v: 1,
            kind: kind.to_string(),
            ts: Some(now_ms()),
            ..Default::default()
        }
    }
}

fn hist(id: String, dir: &str, from: Option<String>, body: String) -> HistoryMsg {
    HistoryMsg {
        id,
        dir: dir.to_string(),
        from_userid: from,
        ts: now_ms(),
        body,
        delivered: dir == "in",
        ..Default::default()
    }
}

/// Last known reachability of a relay node (from the register/poll round),
/// in-memory only. Drives the status dot on the node card in the UI.
#[derive(Clone, Debug)]
pub struct NodeStatus {
    pub ok: bool,
    pub error: Option<String>,
    pub at_ms: u64,
}

/// Parsed+verified view of a pasted invite code, shown before redeeming.
#[derive(Clone, Debug, Serialize)]
pub struct InvitePreview {
    pub kind: String,
    pub id: String,
    pub name: String,
    pub owner_userid: String,
    pub owner_name: String,
    pub nodes: Vec<String>,
    pub member_count: usize,
    pub revision: u64,
    pub already_known: bool,
    pub accepted: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct InviteRedeem {
    pub preview: InvitePreview,
    pub nodes_added: Vec<String>,
}

/// Snapshot view of a node's status: "ok" | "err" | "unknown" (never checked).
#[derive(Clone, Debug, Serialize)]
pub struct NodeStatusView {
    pub addr: String,
    pub state: &'static str,
    pub error: Option<String>,
    pub at_ms: u64,
}

pub struct Core {
    pub identity: Identity,
    pub state: AppState,
    pub nodes: Vec<RelayNode>,
    /// userid -> typing-indicator expiry (epoch ms), in-memory only
    pub typing: HashMap<String, u64>,
    /// addr -> last register/poll outcome, in-memory only
    pub node_status: HashMap<String, NodeStatus>,
    /// Node addrs this session already registered on (poll skips the extra
    /// register round-trip; evicted when a node says "unauthorized").
    pub registered_nodes: HashSet<String>,
    /// Last poll timestamp used; bumped monotonically so rapid successive
    /// polls never reuse a signature (relay replay window).
    pub last_poll_ts: u64,
}

impl Core {
    pub fn new(identity: Identity, state: AppState, nodes: Vec<RelayNode>) -> Self {
        Self {
            identity,
            state,
            nodes,
            typing: HashMap::new(),
            node_status: HashMap::new(),
            registered_nodes: HashSet::new(),
            last_poll_ts: 0,
        }
    }

    fn set_node_ok(&mut self, addr: &str) {
        self.node_status.insert(
            addr.to_string(),
            NodeStatus {
                ok: true,
                error: None,
                at_ms: now_ms(),
            },
        );
    }

    fn set_node_err(&mut self, addr: &str, error: String) {
        self.node_status.insert(
            addr.to_string(),
            NodeStatus {
                ok: false,
                error: Some(error),
                at_ms: now_ms(),
            },
        );
    }

    /// Per-node status in configured-node order; nodes never checked report "unknown".
    pub fn node_statuses(&self) -> Vec<NodeStatusView> {
        self.nodes
            .iter()
            .map(|n| match self.node_status.get(&n.addr) {
                Some(s) => NodeStatusView {
                    addr: n.addr.clone(),
                    state: if s.ok { "ok" } else { "err" },
                    error: s.error.clone(),
                    at_ms: s.at_ms,
                },
                None => NodeStatusView {
                    addr: n.addr.clone(),
                    state: "unknown",
                    error: None,
                    at_ms: 0,
                },
            })
            .collect()
    }

    /// Relay node a 1:1 chat with `userid` deposits to (the placement rule in
    /// relay_for), and that node's last known state. "err" also covers "no
    /// nodes configured" — such a chat cannot send or receive.
    pub fn peer_relay(&self, userid: &str) -> (Option<String>, &'static str) {
        if self.nodes.is_empty() {
            return (None, "err");
        }
        match self.relay_for(userid) {
            Ok(n) => {
                let state = match self.node_status.get(&n.addr) {
                    Some(s) => {
                        if s.ok {
                            "ok"
                        } else {
                            "err"
                        }
                    }
                    None => "unknown",
                };
                (Some(n.addr), state)
            }
            Err(_) => (None, "err"),
        }
    }

    /// Group mail arrives via your own mailbox as polled on every configured
    /// node, so a group is unreachable only when every node is err (or none
    /// are configured).
    pub fn any_node_state(&self) -> &'static str {
        if self.nodes.is_empty() {
            return "err";
        }
        let mut any_err = false;
        for n in &self.nodes {
            match self.node_status.get(&n.addr) {
                Some(s) if s.ok => return "ok",
                Some(_) => any_err = true,
                None => {}
            }
        }
        if any_err {
            "err"
        } else {
            "unknown"
        }
    }

    pub fn my_card_json(&self) -> String {
        let mut card = self.identity.card(Some(self.state.display_name.clone()));
        card.pic_b64 = self.state.profile_pic_b64.clone();
        Identity::encode_card(&card)
    }

    pub fn add_contact(&mut self, card_encoded: &str, petname: &str) -> Result<Contact> {
        let card = Identity::decode_card(card_encoded)?;
        if card.userid == self.identity.userid {
            return Err("cannot add yourself".into());
        }
        let contact = Contact::from_card(card, petname.to_string());
        self.state
            .contacts
            .insert(contact.userid.clone(), contact.clone());
        Ok(contact)
    }

    fn relay_for(&self, userid: &str) -> Result<RelayNode> {
        if self.nodes.is_empty() {
            return Err("no relay nodes configured (nodes.json)".into());
        }
        let mut h = Sha256::new();
        h.update(userid.as_bytes());
        let d = h.finalize();
        let idx = (d[0] as usize) % self.nodes.len();
        Ok(self.nodes[idx].clone())
    }

    fn encrypt_inner(&self, to: &Contact, inner: &Inner) -> Result<EnvelopeV3> {
        let plain = serde_json::to_vec(inner).map_err(|e| e.to_string())?;
        xsro_rs::encrypt(&to.recipient_public, &plain, &self.identity.signer.secret)
            .map_err(|e| e.to_string())
    }

    async fn deliver_entry(&mut self, entry_id: &str) -> Result<bool> {
        let Some(pos) = self.state.outbox.iter().position(|e| e.id == entry_id) else {
            return Ok(false);
        };
        let entry = self.state.outbox[pos].clone();
        let Some(contact) = self.state.contacts.get(&entry.to_userid).cloned() else {
            return Err("contact gone".into());
        };
        let node = self.relay_for(&entry.to_userid)?;
        let token = signer_mailbox_token(&contact.signer_public);
        let req = ClientReq::Deposit {
            token,
            recipient_signer_ed_b64: xsro_rs::b64u_encode(&contact.signer_public.ed25519),
            envelope: entry.envelope.clone(),
        };
        match send_req(&node.addr, &req).await {
            Ok(RelayResp::OkDeposit { .. }) => {
                self.state.outbox.retain(|e| e.id != entry_id);
                if let Some(hid) = &entry.history_id {
                    for msgs in self.state.history.values_mut() {
                        for m in msgs.iter_mut() {
                            if &m.id == hid {
                                m.sent = true;
                            }
                        }
                    }
                }
                Ok(true)
            }
            Ok(RelayResp::Err { error }) => {
                if error == "unauthorized" || error.contains("not registered") {
                    self.registered_nodes.remove(&node.addr);
                }
                if let Some(e) = self.state.outbox.iter_mut().find(|e| e.id == entry_id) {
                    e.attempts += 1;
                    e.next_attempt_ms = outbox_next_attempt(e.attempts, &e.id);
                }
                Err(error)
            }
            Ok(_) => Err("unexpected relay response".into()),
            Err(e) => {
                if let Some(en) = self.state.outbox.iter_mut().find(|x| x.id == entry_id) {
                    en.attempts += 1;
                    en.next_attempt_ms = outbox_next_attempt(en.attempts, &en.id);
                }
                Err(e)
            }
        }
    }

    async fn queue_and_try(
        &mut self,
        to_userid: &str,
        envelope: EnvelopeV3,
        history_id: Option<String>,
    ) -> Result<String> {
        let id = envelope.message_id.clone();
        self.state.outbox.push(OutboxEntry {
            id: new_local_id(),
            to_userid: to_userid.to_string(),
            envelope,
            attempts: 0,
            next_attempt_ms: 0,
            history_id,
        });
        let entry_id = self.state.outbox.last().unwrap().id.clone();
        let _ = self.deliver_entry(&entry_id).await;
        Ok(id)
    }

    async fn deliver_once(&self, to_userid: &str, envelope: EnvelopeV3) -> bool {
        let Some(contact) = self.state.contacts.get(to_userid) else {
            return false;
        };
        let Ok(node) = self.relay_for(to_userid) else {
            return false;
        };
        let req = ClientReq::Deposit {
            token: signer_mailbox_token(&contact.signer_public),
            recipient_signer_ed_b64: xsro_rs::b64u_encode(&contact.signer_public.ed25519),
            envelope,
        };
        matches!(
            send_req(&node.addr, &req).await,
            Ok(RelayResp::OkDeposit { .. })
        )
    }

    fn resolve_reply(&self, reply_to_id: &str) -> (Option<String>, Option<String>) {
        for msgs in self.state.history.values() {
            if let Some(m) = msgs.iter().find(|m| m.id == reply_to_id) {
                let body: String = m.body.chars().take(300).collect();
                return (m.from_userid.clone(), Some(body));
            }
        }
        (None, None)
    }

    fn apply_reply(&self, inner: &mut Inner, reply_to_id: Option<&str>) {
        if let Some(rid) = reply_to_id {
            let (from, body) = self.resolve_reply(rid);
            inner.reply_to = Some(rid.to_string());
            inner.reply_from = from;
            inner.reply_body = body;
        }
    }

    pub fn find_msg(&self, conv: &str, id: &str) -> Option<HistoryMsg> {
        self.state
            .history
            .get(conv)
            .and_then(|v| v.iter().find(|m| m.id == id).cloned())
    }

    pub async fn send_dm(&mut self, to_userid: &str, body: &str) -> Result<String> {
        self.send_dm_rich(to_userid, body, None, None, None, Vec::new())
            .await
    }

    pub async fn send_dm_rich(
        &mut self,
        to_userid: &str,
        body: &str,
        reply_to_id: Option<&str>,
        file: Option<FileData>,
        forward_from: Option<String>,
        mentions: Vec<String>,
    ) -> Result<String> {
        let contact = self
            .state
            .contacts
            .get(to_userid)
            .cloned()
            .ok_or("unknown contact")?;
        let mut inner = Inner::new(if file.is_some() { "file" } else { "dm" });
        inner.body = Some(body.to_string());
        inner.file = file.clone();
        inner.forward_from = forward_from.clone();
        if !mentions.is_empty() {
            inner.mentions = Some(mentions.clone());
        }
        self.apply_reply(&mut inner, reply_to_id);
        let envelope = self.encrypt_inner(&contact, &inner)?;
        let msgid = envelope.message_id.clone();
        let mut h = hist(
            msgid.clone(),
            "out",
            Some(self.identity.userid.clone()),
            body.to_string(),
        );
        h.reply_to = inner.reply_to.clone();
        h.reply_from = inner.reply_from.clone();
        h.reply_body = inner.reply_body.clone();
        h.forward_from = forward_from;
        h.file = file;
        h.mentions = mentions;
        self.state.push_history(to_userid, h);
        self.queue_and_try(to_userid, envelope, Some(msgid.clone()))
            .await?;
        Ok(msgid)
    }

    pub async fn retry_outbox(&mut self) -> usize {
        let now = now_ms();
        let ids: Vec<String> = self
            .state
            .outbox
            .iter()
            .filter(|e| e.next_attempt_ms <= now)
            .map(|e| e.id.clone())
            .collect();
        let mut delivered = 0;
        for id in ids {
            if self.deliver_entry(&id).await.unwrap_or(false) {
                delivered += 1;
            }
        }
        delivered
    }

    async fn send_inner_to(&mut self, to_userid: &str, inner: Inner) -> Result<String> {
        let contact = self
            .state
            .contacts
            .get(to_userid)
            .cloned()
            .ok_or("unknown contact")?;
        let envelope = self.encrypt_inner(&contact, &inner)?;
        self.queue_and_try(to_userid, envelope, inner.client_msg_id.clone())
            .await
    }

    pub async fn send_typing(&mut self, to_userid: &str) -> Result<()> {
        let Some(contact) = self.state.contacts.get(to_userid).cloned() else {
            return Ok(());
        };
        let env = self.encrypt_inner(&contact, &Inner::new("typing"))?;
        let _ = self.deliver_once(to_userid, env).await;
        Ok(())
    }

    pub async fn send_typing_conv(&mut self, conv: &str) -> Result<()> {
        self.send_typing_signal(conv, "typing").await
    }

    pub async fn send_typing_stop_conv(&mut self, conv: &str) -> Result<()> {
        self.send_typing_signal(conv, "typing_stop").await
    }

    async fn send_typing_signal(&mut self, conv: &str, kind: &str) -> Result<()> {
        if let Some(gid) = conv.strip_prefix("group:") {
            let Some(g) = self.state.groups.get(gid).cloned() else {
                return Ok(());
            };
            let mut inner = Inner::new(kind);
            inner.group_id = Some(gid.to_string());
            let my = self.identity.userid.clone();
            let rcpts: Vec<String> = g
                .descriptor
                .members
                .iter()
                .map(|m| m.userid.clone())
                .filter(|u| u != &my)
                .collect();
            self.fanout(&rcpts, inner).await;
            Ok(())
        } else {
            let Some(contact) = self.state.contacts.get(conv).cloned() else {
                return Ok(());
            };
            let env = self.encrypt_inner(&contact, &Inner::new(kind))?;
            let _ = self.deliver_once(conv, env).await;
            Ok(())
        }
    }

    async fn fanout(&mut self, recipients: &[String], mut inner: Inner) {
        // cloned per recipient via encrypt per contact inside send_inner_to
        let base = std::mem::take(&mut inner);
        for r in recipients {
            let _ = self.send_inner_to(r, base.clone()).await;
        }
    }

    fn conv_recipients(&self, conv: &str) -> Result<Vec<String>> {
        if let Some(gid) = conv.strip_prefix("group:") {
            let g = self.state.groups.get(gid).ok_or("unknown group")?;
            Ok(g.descriptor
                .members
                .iter()
                .map(|m| m.userid.clone())
                .filter(|u| u != &self.identity.userid)
                .collect())
        } else {
            Ok(vec![conv.to_string()])
        }
    }

    pub async fn send_edit(
        &mut self,
        conv: &str,
        target_id: &str,
        new_body: &str,
        mentions: Vec<String>,
    ) -> Result<()> {
        if let Some(msgs) = self.state.history.get_mut(conv) {
            if let Some(m) = msgs
                .iter_mut()
                .find(|m| m.id == target_id && m.dir == "out")
            {
                m.body = new_body.to_string();
                m.edited = true;
                m.mentions = mentions.clone();
            }
        }
        let mut inner = Inner::new("edit");
        inner.body = Some(new_body.to_string());
        inner.ack_for = Some(target_id.to_string());
        if !mentions.is_empty() {
            inner.mentions = Some(mentions);
        }
        if let Some(gid) = conv.strip_prefix("group:") {
            inner.group_id = Some(gid.to_string());
        }
        let rcpts = self.conv_recipients(conv)?;
        self.fanout(&rcpts, inner).await;
        Ok(())
    }

    pub async fn send_delete(&mut self, conv: &str, target_id: &str) -> Result<()> {
        if let Some(msgs) = self.state.history.get_mut(conv) {
            if let Some(m) = msgs.iter_mut().find(|m| m.id == target_id) {
                m.deleted = true;
                m.file = None;
                m.body.clear();
                m.reply_body = None;
                m.mentions.clear();
                m.reactions.clear();
            }
        }
        let mut inner = Inner::new("delete_msg");
        inner.ack_for = Some(target_id.to_string());
        if let Some(gid) = conv.strip_prefix("group:") {
            inner.group_id = Some(gid.to_string());
        }
        let rcpts = self.conv_recipients(conv)?;
        self.fanout(&rcpts, inner).await;
        Ok(())
    }

    pub async fn send_reaction(&mut self, conv: &str, target_id: &str, emoji: &str) -> Result<()> {
        // optimistic local toggle
        if let Some(msgs) = self.state.history.get_mut(conv) {
            if let Some(m) = msgs.iter_mut().find(|m| m.id == target_id) {
                if emoji.is_empty() {
                    m.reactions.remove(&self.identity.userid.clone());
                } else {
                    m.reactions
                        .insert(self.identity.userid.clone(), emoji.to_string());
                }
            }
        }
        let mut inner = Inner::new("reaction");
        inner.target_id = Some(target_id.to_string());
        inner.emoji = Some(emoji.to_string());
        if let Some(gid) = conv.strip_prefix("group:") {
            inner.group_id = Some(gid.to_string());
        }
        let rcpts = self.conv_recipients(conv)?;
        self.fanout(&rcpts, inner).await;
        Ok(())
    }

    pub async fn forward_message(
        &mut self,
        src_conv: &str,
        msg_id: &str,
        dest_conv: &str,
    ) -> Result<String> {
        let src = self
            .find_msg(src_conv, msg_id)
            .ok_or("source message not found")?;
        if src.deleted {
            return Err("cannot forward a deleted message".into());
        }
        let from_label = src.from_userid.clone().unwrap_or_default();
        if let Some(gid) = dest_conv.strip_prefix("group:") {
            self.send_group_rich(
                gid,
                &src.body,
                None,
                src.file.clone(),
                Some(from_label),
                Vec::new(),
            )
            .await
        } else {
            self.send_dm_rich(
                dest_conv,
                &src.body,
                None,
                src.file.clone(),
                Some(from_label),
                Vec::new(),
            )
            .await
        }
    }

    pub fn set_pinned(&mut self, conv: &str, pinned: bool) {
        toggle_flag(&mut self.state.pinned, conv, pinned);
        if !pinned {
            // no-op
        } else {
            toggle_flag(&mut self.state.archived, conv, false);
        }
    }

    pub fn set_archived(&mut self, conv: &str, archived: bool) {
        toggle_flag(&mut self.state.archived, conv, archived);
        if archived {
            toggle_flag(&mut self.state.pinned, conv, false);
        }
    }

    pub async fn poll_all(&mut self) -> Result<usize> {
        self.typing.retain(|_, expiry| *expiry > now_ms());
        // Per-node: one bad node must not block the others (its status goes
        // red instead). The first error is still returned at the end.
        // Registration runs concurrently (one shared signature): a dead
        // node costs one connect timeout total, not one per node paid in
        // sequence — this runs on the boot path before first paint.
        let mut first_err: Option<String> = None;
        let reg_ts = now_ms();
        let reg_sig = xsro_rs::b64u_encode(&self.identity.ed_sign(
            &crate::proto::register_sig_msg(&self.identity.mailbox_token, reg_ts),
        ));
        let reg_token = self.identity.mailbox_token.clone();
        let reg_userid = self.identity.signer_userid();
        let reg_ed = self.identity.ed_public_b64();
        let reg_pq = self.identity.pq_public_b64();
        let mut reg_join = tokio::task::JoinSet::new();
        for node in self.nodes.clone() {
            if self.registered_nodes.contains(&node.addr) {
                continue;
            }
            let req = ClientReq::Register {
                token: reg_token.clone(),
                userid: reg_userid.clone(),
                signer_ed_b64: reg_ed.clone(),
                signer_pq_b64: reg_pq.clone(),
                ts: reg_ts,
                sig_b64: reg_sig.clone(),
            };
            let addr = node.addr.clone();
            reg_join.spawn(async move {
                let resp = send_req(&addr, &req).await;
                (addr, resp)
            });
        }
        while let Some(joined) = reg_join.join_next().await {
            if let Ok((addr, resp)) = joined {
                match resp {
                    Ok(RelayResp::OkRegister) => {
                        self.registered_nodes.insert(addr.clone());
                        self.set_node_ok(&addr);
                    }
                    Ok(RelayResp::Err { error }) => {
                        self.set_node_err(&addr, error.clone());
                        if first_err.is_none() {
                            first_err = Some(error);
                        }
                    }
                    Ok(_) => {
                        let e = "unexpected relay response".to_string();
                        self.set_node_err(&addr, e.clone());
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                    Err(e) => {
                        self.set_node_err(&addr, e.clone());
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                }
            }
        }
        let _ = self.retry_outbox().await;
        // Fetch from all nodes concurrently (one shared signature: the poll
        // message only depends on mailbox token + timestamp), then process
        // sequentially below since state mutation needs &mut self.
        let fetch_ts = {
            let t = now_ms();
            if t <= self.last_poll_ts {
                self.last_poll_ts + 1
            } else {
                t
            }
        };
        self.last_poll_ts = fetch_ts;
        let fetch_sig = xsro_rs::b64u_encode(&self.identity.ed_sign(&crate::proto::poll_sig_msg(
            &self.identity.mailbox_token,
            fetch_ts,
        )));
        let fetch_token = self.identity.mailbox_token.clone();
        let mut joinset = tokio::task::JoinSet::new();
        for node in self.nodes.clone() {
            let req = ClientReq::Poll {
                token: fetch_token.clone(),
                ts: fetch_ts,
                sig_b64: fetch_sig.clone(),
            };
            let addr = node.addr.clone();
            joinset.spawn(async move {
                let resp = send_req(&addr, &req).await;
                (addr, resp)
            });
        }
        let mut fetched: Vec<(String, std::result::Result<RelayResp, String>)> = Vec::new();
        while let Some(joined) = joinset.join_next().await {
            if let Ok(pair) = joined {
                fetched.push(pair);
            }
        }
        let mut processed = 0usize;
        for (node_addr, poll_result) in fetched {
            let messages = match poll_result {
                // has_more needs no cursor: processed ids are deleted below,
                // so the next poll returns the next prefix.
                Ok(RelayResp::OkPoll { messages, .. }) => {
                    self.set_node_ok(&node_addr);
                    messages
                }
                Ok(RelayResp::Err { error }) => {
                    if error == "unauthorized" || error.contains("not registered") {
                        self.registered_nodes.remove(&node_addr);
                    }
                    self.set_node_err(&node_addr, error.clone());
                    if first_err.is_none() {
                        first_err = Some(error);
                    }
                    continue;
                }
                Ok(_) => {
                    let e = "unexpected relay response".to_string();
                    self.set_node_err(&node_addr, e.clone());
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                    continue;
                }
                Err(e) => {
                    self.set_node_err(&node_addr, e.clone());
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                    continue;
                }
            };
            let mut delete_ids: Vec<String> = Vec::new();
            for stored in messages {
                let env = stored.envelope.clone();
                let Some(contact) = self
                    .state
                    .contact_by_sender_key_id(&env.sender_key_id)
                    .cloned()
                else {
                    // Undecryptable (unknown sender): delete it, otherwise it
                    // would sit at the head of every poll page forever.
                    delete_ids.push(stored.id);
                    continue;
                };
                let mut replay = StateReplay {
                    set: self.state.claimed_set(),
                };
                let plain = match xsro_rs::decrypt(
                    &env,
                    &self.identity.recipient.secret,
                    &contact.signer_public,
                    &mut replay,
                ) {
                    Ok(p) => p,
                    Err(_) => {
                        self.state.sync_claimed(&replay.set);
                        delete_ids.push(stored.id);
                        continue;
                    }
                };
                self.state.sync_claimed(&replay.set);
                let inner: Inner = match serde_json::from_slice(&plain) {
                    Ok(i) => i,
                    Err(_) => {
                        delete_ids.push(stored.id);
                        continue;
                    }
                };
                self.process_inner(&contact, &env, &inner).await;
                delete_ids.push(stored.id);
                processed += 1;
            }
            if !delete_ids.is_empty() {
                let ts2 = now_ms();
                let sig2 = self.identity.ed_sign(&crate::proto::delete_sig_msg(
                    &self.identity.mailbox_token,
                    &delete_ids,
                    ts2,
                ));
                let req = ClientReq::Delete {
                    token: self.identity.mailbox_token.clone(),
                    ids: delete_ids,
                    ts: ts2,
                    sig_b64: xsro_rs::b64u_encode(&sig2),
                };
                let _ = send_req(&node_addr, &req).await;
            }
        }
        let _ = self.retry_outbox().await;
        if let Some(e) = first_err {
            return Err(e);
        }
        Ok(processed)
    }

    /// Group-scoped inner messages are only honored from accepted members.
    fn group_participant(&self, gid: &str, from: &str) -> bool {
        self.state
            .groups
            .get(gid)
            .map(|g| g.accepted && g.descriptor.member(from).is_some())
            .unwrap_or(false)
    }

    fn conv_for(&self, contact_userid: &str, inner: &Inner) -> String {
        if let Some(gid) = &inner.group_id {
            format!("group:{gid}")
        } else {
            contact_userid.to_string()
        }
    }

    async fn process_inner(&mut self, contact: &Contact, env: &EnvelopeV3, inner: &Inner) {
        let from = contact.userid.clone();
        match inner.kind.as_str() {
            "dm" | "file" => {
                let mut h = hist(
                    env.message_id.clone(),
                    "in",
                    Some(from.clone()),
                    inner.body.clone().unwrap_or_default(),
                );
                h.reply_to = inner.reply_to.clone();
                h.reply_from = inner.reply_from.clone();
                h.reply_body = inner.reply_body.clone();
                h.forward_from = inner.forward_from.clone();
                h.file = inner.file.clone();
                h.mentions = inner.mentions.clone().unwrap_or_default();
                self.state.push_history(&from, h);
                let mut ack = Inner::new("ack");
                ack.ack_for = Some(env.message_id.clone());
                ack.group_id = inner.group_id.clone();
                let _ = self.send_inner_to(&from, ack).await;
            }
            "ack" => {
                if let Some(ack_for) = &inner.ack_for {
                    for conv_msgs in self.state.history.values_mut() {
                        for m in conv_msgs.iter_mut() {
                            if &m.id == ack_for && m.dir == "out" {
                                m.delivered = true;
                            }
                        }
                    }
                }
            }
            "receipt" => {
                if let Some(ack_for) = &inner.ack_for {
                    for conv_msgs in self.state.history.values_mut() {
                        for m in conv_msgs.iter_mut() {
                            if &m.id == ack_for && m.dir == "out" {
                                m.read = true;
                                m.delivered = true;
                                if !m.read_by.contains(&from) {
                                    m.read_by.push(from.clone());
                                }
                            }
                        }
                    }
                }
            }
            "edit" => {
                if inner
                    .group_id
                    .as_ref()
                    .map(|gid| !self.group_participant(gid, &from))
                    .unwrap_or(false)
                {
                    return;
                }
                let conv = self.conv_for(&from, inner);
                if let Some(target) = &inner.ack_for {
                    if let Some(msgs) = self.state.history.get_mut(&conv) {
                        if let Some(m) = msgs.iter_mut().find(|m| {
                            &m.id == target
                                && !m.deleted
                                && m.from_userid.as_deref() == Some(from.as_str())
                        }) {
                            m.body = inner.body.clone().unwrap_or_default();
                            m.edited = true;
                        }
                    }
                }
            }
            "delete_msg" => {
                if inner
                    .group_id
                    .as_ref()
                    .map(|gid| !self.group_participant(gid, &from))
                    .unwrap_or(false)
                {
                    return;
                }
                let conv = self.conv_for(&from, inner);
                if let Some(target) = &inner.ack_for {
                    if let Some(msgs) = self.state.history.get_mut(&conv) {
                        if let Some(m) = msgs.iter_mut().find(|m| {
                            &m.id == target && m.from_userid.as_deref() == Some(from.as_str())
                        }) {
                            // Wipe content, not just the file: "delete for
                            // everyone" must not leave plaintext in state.
                            m.deleted = true;
                            m.file = None;
                            m.body.clear();
                            m.reply_body = None;
                            m.mentions.clear();
                            m.reactions.clear();
                        }
                    }
                }
            }
            "reaction" => {
                if inner
                    .group_id
                    .as_ref()
                    .map(|gid| !self.group_participant(gid, &from))
                    .unwrap_or(false)
                {
                    return;
                }
                let conv = self.conv_for(&from, inner);
                if let Some(target) = &inner.target_id {
                    if let Some(msgs) = self.state.history.get_mut(&conv) {
                        if let Some(m) = msgs.iter_mut().find(|m| &m.id == target && !m.deleted) {
                            let emoji = inner.emoji.clone().unwrap_or_default();
                            if emoji.is_empty() {
                                m.reactions.remove(&from);
                            } else {
                                m.reactions.insert(from.clone(), emoji);
                            }
                        }
                    }
                }
            }
            "typing" => {
                if inner
                    .group_id
                    .as_ref()
                    .map(|gid| !self.group_participant(gid, &from))
                    .unwrap_or(false)
                {
                    return;
                }
                let key = match &inner.group_id {
                    Some(gid) => format!("group:{gid}:{from}"),
                    None => from.clone(),
                };
                self.typing.insert(key, now_ms() + 4000);
            }
            "typing_stop" => {
                let key = match &inner.group_id {
                    Some(gid) => format!("group:{gid}:{from}"),
                    None => from.clone(),
                };
                self.typing.remove(&key);
            }
            "profile_update" => {
                if let Some(card) = &inner.card {
                    if card.userid == from
                        && derive_userid(&card.signer_public, &card.recipient_public) == card.userid
                    {
                        if let Some(c) = self.state.contacts.get_mut(&from) {
                            c.pic_b64 = card.pic_b64.clone();
                        }
                    }
                }
            }
            "friend_request" => {
                if let Some(card) = &inner.card {
                    // The card must be the envelope sender's own (pinned)
                    // keys — otherwise anyone could spoof requests for
                    // third parties and get their keys pinned on accept.
                    let valid = card.userid == from
                        && card.userid != self.identity.userid
                        && card.signer_public == contact.signer_public
                        && card.recipient_public == contact.recipient_public
                        && card.pic_b64.len() <= 700_000
                        && derive_userid(&card.signer_public, &card.recipient_public)
                            == card.userid;
                    if valid {
                        let req = FriendRequest {
                            userid: card.userid.clone(),
                            name: card.name.clone().unwrap_or_default(),
                            card: card.clone(),
                            ts: inner.ts.unwrap_or_else(now_ms),
                        };
                        self.state
                            .friend_requests
                            .retain(|r| r.userid != req.userid);
                        self.state.friend_requests.push(req);
                    }
                }
            }
            "friend_accepted" => {
                if let Some(c) = self.state.contacts.get_mut(&from) {
                    c.pending = false;
                }
            }
            "rack_invite" | "rack_update" => {
                if let Some(desc) = &inner.server {
                    // Owner is pinned at first sight: a later descriptor
                    // claiming a different owner is a takeover attempt.
                    let fresh = self
                        .state
                        .servers
                        .get(&desc.server_id)
                        .map(|r| {
                            desc.revision > r.descriptor.revision
                                && desc.owner_userid == r.descriptor.owner_userid
                        })
                        .unwrap_or(true);
                    if fresh && self.verify_server_desc(&from, contact, desc) {
                        let is_update = inner.kind == "rack_update";
                        let rid = desc.server_id.clone();
                        // Preserve a prior Join: an update arriving before
                        // the user accepts must not silently auto-join, and
                        // a re-sent invite must not un-join them.
                        let accepted = self
                            .state
                            .servers
                            .get(&rid)
                            .map(|r| r.accepted)
                            .unwrap_or(false);
                        self.state.servers.insert(
                            rid.clone(),
                            crate::state::ServerState {
                                descriptor: desc.clone(),
                                accepted,
                            },
                        );
                        if !is_update {
                            self.state.push_history(
                                &format!("rack:{rid}"),
                                hist(
                                    env.message_id.clone(),
                                    "sys",
                                    Some(from.clone()),
                                    format!("invited to server \"{}\"", desc.name),
                                ),
                            );
                        }
                    }
                }
            }
            "rack_leave" => {
                if let Some(rid) = &inner.server_id {
                    self.handle_server_leave(&from, rid).await;
                }
            }
            "rack_accepted" => {
                if let Some(rid) = &inner.server_id {
                    if let Some(rs) = self.state.servers.get(rid).cloned() {
                        let desc = rs.descriptor;
                        if desc.owner_userid == self.identity.userid {
                            if let Some(member) = desc.member(&from).cloned() {
                                let gids: Vec<String> =
                                    desc.groups.iter().map(|g| g.group_id.clone()).collect();
                                self.server_sync_add(&gids, &member).await;
                            }
                        }
                    }
                }
            }
            "group_leave" => {
                if let Some(gid) = &inner.group_id {
                    self.handle_group_leave(&from, gid).await;
                }
            }
            "group_invite" | "group_update" => {
                if let Some(desc) = &inner.descriptor {
                    let fresh = self
                        .state
                        .groups
                        .get(&desc.group_id)
                        .map(|g| {
                            desc.revision > g.descriptor.revision
                                && desc.owner_userid == g.descriptor.owner_userid
                        })
                        .unwrap_or(true);
                    if fresh && self.verify_group_desc(&from, contact, desc) {
                        let gid = desc.group_id.clone();
                        let is_update = inner.kind == "group_update";
                        let accepted = self
                            .state
                            .groups
                            .get(&gid)
                            .map(|g| g.accepted)
                            .unwrap_or(false);
                        self.state.groups.insert(
                            gid.clone(),
                            GroupState {
                                descriptor: desc.clone(),
                                accepted,
                            },
                        );
                        if !is_update {
                            self.state.push_history(
                                &format!("group:{gid}"),
                                hist(
                                    env.message_id.clone(),
                                    "sys",
                                    Some(from.clone()),
                                    format!("invited to group \"{}\"", desc.name),
                                ),
                            );
                        }
                    }
                }
            }
            "group_msg" => {
                if let Some(gid) = &inner.group_id {
                    let ok = self
                        .state
                        .groups
                        .get(gid)
                        .map(|g| g.accepted && g.descriptor.member(&from).is_some())
                        .unwrap_or(false);
                    if ok {
                        let mut h = hist(
                            inner
                                .client_msg_id
                                .clone()
                                .unwrap_or_else(|| env.message_id.clone()),
                            "in",
                            Some(from.clone()),
                            inner.body.clone().unwrap_or_default(),
                        );
                        h.reply_to = inner.reply_to.clone();
                        h.reply_from = inner.reply_from.clone();
                        h.reply_body = inner.reply_body.clone();
                        h.forward_from = inner.forward_from.clone();
                        h.file = inner.file.clone();
                        h.mentions = inner.mentions.clone().unwrap_or_default();
                        self.state.push_history(&format!("group:{gid}"), h);
                        // Delivery ack back to the sender (like DMs) so their
                        // ticks advance even before anyone opens the group.
                        let mut ack = Inner::new("ack");
                        ack.ack_for = Some(
                            inner
                                .client_msg_id
                                .clone()
                                .unwrap_or_else(|| env.message_id.clone()),
                        );
                        ack.group_id = Some(gid.clone());
                        let _ = self.send_inner_to(&from, ack).await;
                    }
                }
            }
            _ => {}
        }
    }

    async fn handle_group_leave(&mut self, from_userid: &str, group_id: &str) {
        let Some(gs) = self.state.groups.get(group_id).cloned() else {
            return;
        };
        let desc = gs.descriptor;
        if desc.owner_userid == from_userid {
            // owner left: drop the group locally
            self.state.groups.remove(group_id);
            return;
        }
        // Only an actual member's leave needs processing; anything else is
        // just forced revision churn from a former member.
        if desc.member(from_userid).is_none() {
            return;
        }
        if desc.owner_userid != self.identity.userid {
            return;
        }
        let mut new_desc = desc.clone();
        new_desc.members.retain(|m| m.userid != from_userid);
        new_desc.revision += 1;
        if self.sign_descriptor(&mut new_desc).is_ok() {
            self.state.groups.insert(
                group_id.to_string(),
                GroupState {
                    descriptor: new_desc.clone(),
                    accepted: true,
                },
            );
            self.fanout_descriptor(&new_desc, None).await;
        }
    }

    fn verify_group_desc(&self, from: &str, contact: &Contact, desc: &GroupDescriptor) -> bool {
        if !owner_bound(
            from,
            contact,
            &desc.owner_userid,
            &desc.owner_signer_public,
            &desc.members,
        ) {
            return false;
        }
        if desc.member(&self.identity.userid).is_none() || !members_sane(&desc.members) {
            return false;
        }
        let bytes = desc.signing_bytes();
        let ed_sig = xsro_rs::b64u_decode_strict(&desc.sig_ed_b64).unwrap_or_default();
        let pq_sig = xsro_rs::b64u_decode_strict(&desc.sig_pq_b64).unwrap_or_default();
        xsro_rs::verify_bytes(&desc.owner_signer_public, &bytes, &ed_sig, &pq_sig).is_ok()
    }

    fn sign_descriptor(&self, desc: &mut GroupDescriptor) -> Result<()> {
        let bytes = desc.signing_bytes();
        let (ed, pq) =
            xsro_rs::sign_bytes(&self.identity.signer.secret, &bytes).map_err(|e| e.to_string())?;
        desc.sig_ed_b64 = xsro_rs::b64u_encode(&ed);
        desc.sig_pq_b64 = xsro_rs::b64u_encode(&pq);
        Ok(())
    }

    fn verify_server_desc(
        &self,
        from: &str,
        contact: &Contact,
        desc: &crate::state::ServerDescriptor,
    ) -> bool {
        if !owner_bound(
            from,
            contact,
            &desc.owner_userid,
            &desc.owner_signer_public,
            &desc.members,
        ) {
            return false;
        }
        if desc.member(&self.identity.userid).is_none() || !members_sane(&desc.members) {
            return false;
        }
        let bytes = desc.signing_bytes();
        let ed_sig = xsro_rs::b64u_decode_strict(&desc.sig_ed_b64).unwrap_or_default();
        let pq_sig = xsro_rs::b64u_decode_strict(&desc.sig_pq_b64).unwrap_or_default();
        xsro_rs::verify_bytes(&desc.owner_signer_public, &bytes, &ed_sig, &pq_sig).is_ok()
    }

    fn sign_server_desc(&self, desc: &mut crate::state::ServerDescriptor) -> Result<()> {
        let bytes = desc.signing_bytes();
        let (ed, pq) =
            xsro_rs::sign_bytes(&self.identity.signer.secret, &bytes).map_err(|e| e.to_string())?;
        desc.sig_ed_b64 = xsro_rs::b64u_encode(&ed);
        desc.sig_pq_b64 = xsro_rs::b64u_encode(&pq);
        Ok(())
    }

    async fn fanout_server(
        &mut self,
        desc: &crate::state::ServerDescriptor,
        invite_all: bool,
        invite_to: Option<&str>,
    ) {
        let my = self.identity.userid.clone();
        for m in desc.members.iter().filter(|m| m.userid != my) {
            let kind = if invite_all || invite_to == Some(m.userid.as_str()) {
                "rack_invite"
            } else {
                "rack_update"
            };
            let mut inner = Inner::new(kind);
            inner.server_id = Some(desc.server_id.clone());
            inner.server = Some(desc.clone());
            let _ = self.send_inner_to(&m.userid, inner).await;
        }
    }

    /// Seed a contact from a descriptor member entry if we have none, so
    /// fan-out to that member can actually deliver (mirrors the
    /// find-or-create pattern in `send_friend_request`).
    fn ensure_member_contact(&mut self, m: &GroupMember) {
        if !self.state.contacts.contains_key(&m.userid) {
            self.state.contacts.insert(
                m.userid.clone(),
                Contact {
                    userid: m.userid.clone(),
                    name: String::new(),
                    recipient_public: m.recipient_public.clone(),
                    signer_public: m.signer_public.clone(),
                    pending: true,
                    pic_b64: m.pic_b64.clone(),
                },
            );
        }
    }

    /// Keep server membership authoritative for the groups it lists: mirror a
    /// server join into every listed group this device owns (the server owner
    /// is normally the group owner for server-created groups). Groups owned
    /// by someone else are pointers only — their owner controls membership.
    async fn server_sync_add(&mut self, group_ids: &[String], member: &GroupMember) {
        let mut descs = Vec::new();
        for gid in group_ids {
            if let Some(g) = self.state.groups.get(gid) {
                if g.descriptor.owner_userid == self.identity.userid
                    && g.descriptor.member(&member.userid).is_none()
                {
                    descs.push(g.descriptor.clone());
                }
            }
        }
        for mut desc in descs {
            desc.members.push(member.clone());
            desc.revision += 1;
            if self.sign_descriptor(&mut desc).is_ok() {
                self.state.groups.insert(
                    desc.group_id.clone(),
                    GroupState {
                        descriptor: desc.clone(),
                        accepted: true,
                    },
                );
                self.ensure_member_contact(member);
                let invite_to = member.userid.clone();
                self.fanout_descriptor(&desc, Some(&invite_to)).await;
            }
        }
    }

    /// Mirror a server leave/removal into every listed group this device owns,
    /// so a removed server member stops receiving (and can no longer post to)
    /// the server's channels.
    async fn server_sync_remove(&mut self, group_ids: &[String], userid: &str) {
        let mut descs = Vec::new();
        for gid in group_ids {
            if let Some(g) = self.state.groups.get(gid) {
                if g.descriptor.owner_userid == self.identity.userid
                    && g.descriptor.member(userid).is_some()
                    && userid != g.descriptor.owner_userid
                {
                    descs.push(g.descriptor.clone());
                }
            }
        }
        for mut desc in descs {
            desc.members.retain(|m| m.userid != userid);
            desc.revision += 1;
            if self.sign_descriptor(&mut desc).is_ok() {
                self.state.groups.insert(
                    desc.group_id.clone(),
                    GroupState {
                        descriptor: desc.clone(),
                        accepted: true,
                    },
                );
                let remaining: Vec<GroupMember> = desc.members.clone();
                for m in &remaining {
                    self.ensure_member_contact(m);
                }
                self.fanout_descriptor(&desc, None).await;
            }
        }
    }

    fn own_server_desc(&self, server_id: &str) -> Result<crate::state::ServerDescriptor> {
        let r = self.state.servers.get(server_id).ok_or("unknown server")?;
        if r.descriptor.owner_userid != self.identity.userid {
            return Err("only the server owner can do that".into());
        }
        Ok(r.descriptor.clone())
    }

    fn new_server(
        &mut self,
        name: &str,
        members: Vec<GroupMember>,
        groups: Vec<crate::state::ServerGroupRef>,
    ) -> Result<crate::state::ServerDescriptor> {
        let mut nonce = vec![0u8; 32];
        getrandom::fill(&mut nonce).map_err(|e| e.to_string())?;
        let mut h = sha2::Sha256::new();
        h.update(self.identity.userid.as_bytes());
        h.update(&nonce);
        let server_id = xsro_rs::b64u_encode(&h.finalize());
        let default_group_id = if groups.len() == 1 {
            groups[0].group_id.clone()
        } else {
            String::new()
        };
        let mut desc = crate::state::ServerDescriptor {
            server_id,
            name: name.to_string(),
            owner_userid: self.identity.userid.clone(),
            owner_signer_public: self.identity.signer.public.clone(),
            revision: 1,
            created_ms: now_ms(),
            members,
            groups,
            pic_b64: String::new(),
            description: String::new(),
            default_group_id,
            sig_ed_b64: String::new(),
            sig_pq_b64: String::new(),
        };
        self.sign_server_desc(&mut desc)?;
        self.state.servers.insert(
            desc.server_id.clone(),
            crate::state::ServerState {
                descriptor: desc.clone(),
                accepted: true,
            },
        );
        Ok(desc)
    }

    pub async fn create_server(&mut self, name: &str, member_userids: &[String]) -> Result<String> {
        let mut members = vec![self.member_from_contact(&self.identity.userid)?];
        for u in member_userids {
            if u != &self.identity.userid && !members.iter().any(|m| m.userid == *u) {
                members.push(self.member_from_contact(u)?);
            }
        }
        let desc = self.new_server(name, members, vec![])?;
        let rid = desc.server_id.clone();
        self.fanout_server(&desc, true, None).await;
        Ok(rid)
    }

    pub async fn convert_group_to_server(&mut self, group_id: &str) -> Result<String> {
        let g = self.state.groups.get(group_id).ok_or("unknown group")?;
        if g.descriptor.owner_userid != self.identity.userid {
            return Err("only the group owner can convert it to a server".into());
        }
        let desc_group = g.descriptor.clone();
        let desc = self.new_server(
            &desc_group.name,
            desc_group.members.clone(),
            vec![crate::state::ServerGroupRef {
                group_id: group_id.to_string(),
                name: desc_group.name.clone(),
                category: String::new(),
            }],
        )?;
        let rid = desc.server_id.clone();
        self.fanout_server(&desc, true, None).await;
        Ok(rid)
    }

    pub async fn accept_server(&mut self, server_id: &str) -> Result<()> {
        let desc = self
            .state
            .servers
            .get(server_id)
            .ok_or("unknown server")?
            .descriptor
            .clone();
        self.state
            .servers
            .get_mut(server_id)
            .ok_or("unknown server")?
            .accepted = true;
        // Tell the owner we joined: if the original channel sync was lost
        // (envelope dropped), the owner re-delivers channel invites.
        if desc.owner_userid != self.identity.userid && desc.member(&self.identity.userid).is_some()
        {
            let mut inner = Inner::new("rack_accepted");
            inner.server_id = Some(server_id.to_string());
            let _ = self.send_inner_to(&desc.owner_userid, inner).await;
        }
        Ok(())
    }

    /// Local-only star/unstar of a history message (saved messages view).
    pub fn set_starred(&mut self, conv: &str, id: &str, on: bool) -> Result<()> {
        let msgs = self
            .state
            .history
            .get_mut(conv)
            .ok_or("unknown conversation")?;
        let m = msgs
            .iter_mut()
            .find(|m| m.id == id)
            .ok_or("unknown message")?;
        m.starred = on;
        Ok(())
    }

    /// Local-only mute toggle (suppresses sound/desktop alerts per chat).
    pub fn set_muted(&mut self, conv: &str, on: bool) {
        toggle_flag(&mut self.state.muted, conv, on);
    }

    pub async fn set_server_profile(
        &mut self,
        server_id: &str,
        description: &str,
        pic_b64: &str,
    ) -> Result<()> {
        if pic_b64.len() > 700_000 {
            return Err("server picture too large".into());
        }
        let mut desc = self.own_server_desc(server_id)?;
        desc.description = description.chars().take(500).collect();
        desc.pic_b64 = pic_b64.to_string();
        self.update_server(desc).await
    }

    pub async fn set_server_channel_category(
        &mut self,
        server_id: &str,
        group_id: &str,
        category: &str,
    ) -> Result<()> {
        let mut desc = self.own_server_desc(server_id)?;
        let cref = desc
            .groups
            .iter_mut()
            .find(|g| g.group_id == group_id)
            .ok_or("group not in server")?;
        cref.category = category.chars().take(32).collect();
        self.update_server(desc).await
    }

    pub async fn set_server_default_channel(&mut self, server_id: &str, group_id: &str) -> Result<()> {
        let mut desc = self.own_server_desc(server_id)?;
        if !group_id.is_empty() && !desc.groups.iter().any(|g| g.group_id == group_id) {
            return Err("group not in server".into());
        }
        desc.default_group_id = group_id.to_string();
        self.update_server(desc).await
    }

    /// Owner deletes the server: notify every member (their clients drop
    /// the server on owner `rack_leave`), then remove it locally. Channels
    /// survive as standalone groups.
    pub async fn delete_server(&mut self, server_id: &str) -> Result<()> {
        let desc = self.own_server_desc(server_id)?;
        let members: Vec<GroupMember> = desc
            .members
            .iter()
            .filter(|m| m.userid != self.identity.userid)
            .cloned()
            .collect();
        for m in &members {
            self.ensure_member_contact(m);
            let mut inner = Inner::new("rack_leave");
            inner.server_id = Some(server_id.to_string());
            let _ = self.send_inner_to(&m.userid, inner).await;
        }
        self.state.servers.remove(server_id);
        Ok(())
    }

    async fn update_server(&mut self, mut desc: crate::state::ServerDescriptor) -> Result<()> {
        desc.revision += 1;
        self.sign_server_desc(&mut desc)?;
        self.state.servers.insert(
            desc.server_id.clone(),
            crate::state::ServerState {
                descriptor: desc.clone(),
                accepted: true,
            },
        );
        self.fanout_server(&desc, false, None).await;
        Ok(())
    }

    pub async fn rename_server(&mut self, server_id: &str, name: &str) -> Result<()> {
        let mut desc = self.own_server_desc(server_id)?;
        desc.name = name.to_string();
        self.update_server(desc).await
    }

    pub async fn add_channel_to_server(&mut self, server_id: &str, group_id: &str) -> Result<()> {
        let mut desc = self.own_server_desc(server_id)?;
        if desc.groups.iter().any(|g| g.group_id == group_id) {
            return Err("group already in server".into());
        }
        let g = self.state.groups.get(group_id).ok_or("unknown group")?;
        if g.descriptor.member(&self.identity.userid).is_none() {
            return Err("you are not a member of that group".into());
        }
        let gname = g.descriptor.name.clone();
        let server_members: Vec<GroupMember> = desc
            .members
            .iter()
            .filter(|m| m.userid != self.identity.userid)
            .cloned()
            .collect();
        desc.groups.push(crate::state::ServerGroupRef {
            group_id: group_id.to_string(),
            name: gname,
            category: String::new(),
        });
        if desc.default_group_id.is_empty() {
            desc.default_group_id = group_id.to_string();
        }
        self.update_server(desc).await?;
        // Mirror server membership into the group (no-op unless we own it).
        for m in &server_members {
            self.server_sync_add(&[group_id.to_string()], m).await;
        }
        Ok(())
    }

    pub async fn remove_channel_from_server(&mut self, server_id: &str, group_id: &str) -> Result<()> {
        let mut desc = self.own_server_desc(server_id)?;
        let before = desc.groups.len();
        desc.groups.retain(|g| g.group_id != group_id);
        if desc.groups.len() == before {
            return Err("group not in server".into());
        }
        if desc.default_group_id == group_id {
            desc.default_group_id = desc
                .groups
                .first()
                .map(|g| g.group_id.clone())
                .unwrap_or_default();
        }
        self.update_server(desc).await
    }

    pub async fn move_channel_in_server(
        &mut self,
        server_id: &str,
        group_id: &str,
        up: bool,
    ) -> Result<()> {
        let mut desc = self.own_server_desc(server_id)?;
        let pos = desc
            .groups
            .iter()
            .position(|g| g.group_id == group_id)
            .ok_or("group not in server")?;
        let other = if up {
            pos.checked_sub(1)
        } else if pos + 1 < desc.groups.len() {
            Some(pos + 1)
        } else {
            None
        };
        let Some(other) = other else { return Ok(()) };
        desc.groups.swap(pos, other);
        self.update_server(desc).await
    }

    pub async fn add_server_member(&mut self, server_id: &str, userid: &str) -> Result<()> {
        let mut desc = self.own_server_desc(server_id)?;
        if desc.member(userid).is_some() {
            return Err("already a server member".into());
        }
        let member = self.member_from_contact(userid)?;
        desc.members.push(member.clone());
        let group_ids: Vec<String> = desc.groups.iter().map(|g| g.group_id.clone()).collect();
        desc.revision += 1;
        self.sign_server_desc(&mut desc)?;
        self.state.servers.insert(
            desc.server_id.clone(),
            crate::state::ServerState {
                descriptor: desc.clone(),
                accepted: true,
            },
        );
        self.fanout_server(&desc, false, Some(userid)).await;
        // A new server member joins the server's channels we own, too.
        self.server_sync_add(&group_ids, &member).await;
        Ok(())
    }

    pub async fn remove_server_member(&mut self, server_id: &str, userid: &str) -> Result<()> {
        let mut desc = self.own_server_desc(server_id)?;
        if userid == desc.owner_userid {
            return Err("cannot remove the server owner".into());
        }
        desc.members.retain(|m| m.userid != userid);
        let group_ids: Vec<String> = desc.groups.iter().map(|g| g.group_id.clone()).collect();
        self.update_server(desc).await?;
        self.server_sync_remove(&group_ids, userid).await;
        Ok(())
    }

    pub async fn leave_server(&mut self, server_id: &str) -> Result<()> {
        let desc = self
            .state
            .servers
            .get(server_id)
            .map(|r| r.descriptor.clone())
            .ok_or("unknown server")?;
        self.state.servers.remove(server_id);
        if desc.owner_userid != self.identity.userid {
            let mut inner = Inner::new("rack_leave");
            inner.server_id = Some(server_id.to_string());
            let _ = self.send_inner_to(&desc.owner_userid, inner).await;
            // Leaving a server also leaves its channels (unless we own a
            // channel ourselves — those survive standalone).
            let group_ids: Vec<String> = desc.groups.iter().map(|g| g.group_id.clone()).collect();
            for gid in &group_ids {
                let mine = self
                    .state
                    .groups
                    .get(gid)
                    .map(|g| {
                        g.descriptor.owner_userid != self.identity.userid
                            && g.descriptor.member(&self.identity.userid).is_some()
                    })
                    .unwrap_or(false);
                if mine {
                    let _ = self.leave_group(gid).await;
                }
            }
        }
        Ok(())
    }

    async fn handle_server_leave(&mut self, from_userid: &str, server_id: &str) {
        let Some(rs) = self.state.servers.get(server_id).cloned() else {
            return;
        };
        let desc = rs.descriptor;
        if desc.owner_userid == from_userid {
            self.state.servers.remove(server_id);
            return;
        }
        if desc.member(from_userid).is_none() {
            return;
        }
        if desc.owner_userid != self.identity.userid {
            return;
        }
        let group_ids: Vec<String> = desc.groups.iter().map(|g| g.group_id.clone()).collect();
        let mut new_desc = desc.clone();
        new_desc.members.retain(|m| m.userid != from_userid);
        new_desc.revision += 1;
        if self.sign_server_desc(&mut new_desc).is_ok() {
            self.state.servers.insert(
                server_id.to_string(),
                crate::state::ServerState {
                    descriptor: new_desc.clone(),
                    accepted: true,
                },
            );
            self.fanout_server(&new_desc, false, None).await;
            self.server_sync_remove(&group_ids, from_userid).await;
        }
    }

    fn member_from_contact(&self, userid: &str) -> Result<GroupMember> {
        if userid == self.identity.userid {
            return Ok(GroupMember {
                userid: userid.to_string(),
                recipient_public: self.identity.recipient.public.clone(),
                signer_public: self.identity.signer.public.clone(),
                pic_b64: self.state.profile_pic_b64.clone(),
            });
        }
        let c = self.state.contacts.get(userid).ok_or("unknown member")?;
        Ok(GroupMember {
            userid: userid.to_string(),
            recipient_public: c.recipient_public.clone(),
            signer_public: c.signer_public.clone(),
            pic_b64: c.pic_b64.clone(),
        })
    }

    async fn fanout_descriptor(&mut self, desc: &GroupDescriptor, invite_to: Option<&str>) {
        let my = self.identity.userid.clone();
        for m in desc.members.iter().filter(|m| m.userid != my) {
            let kind = if invite_to == Some(m.userid.as_str()) {
                "group_invite"
            } else {
                "group_update"
            };
            let mut inner = Inner::new(kind);
            inner.group_id = Some(desc.group_id.clone());
            inner.revision = Some(desc.revision);
            inner.descriptor = Some(desc.clone());
            let _ = self.send_inner_to(&m.userid, inner).await;
        }
    }

    fn own_group_desc(&self, group_id: &str) -> Result<GroupDescriptor> {
        let g = self.state.groups.get(group_id).ok_or("unknown group")?;
        if g.descriptor.owner_userid != self.identity.userid {
            return Err("only the group owner can do that".into());
        }
        Ok(g.descriptor.clone())
    }

    pub async fn create_group(&mut self, name: &str, member_userids: &[String]) -> Result<String> {
        let mut nonce = vec![0u8; 32];
        getrandom::fill(&mut nonce).map_err(|e| e.to_string())?;
        let mut h = sha2::Sha256::new();
        h.update(self.identity.userid.as_bytes());
        h.update(&nonce);
        let group_id = xsro_rs::b64u_encode(&h.finalize());
        let mut members = vec![self.member_from_contact(&self.identity.userid)?];
        for u in member_userids {
            if u != &self.identity.userid && !members.iter().any(|m| m.userid == *u) {
                members.push(self.member_from_contact(u)?);
            }
        }
        let mut desc = GroupDescriptor {
            group_id: group_id.clone(),
            name: name.to_string(),
            owner_userid: self.identity.userid.clone(),
            owner_signer_public: self.identity.signer.public.clone(),
            revision: 1,
            created_ms: now_ms(),
            members,
            sig_ed_b64: String::new(),
            sig_pq_b64: String::new(),
        };
        self.sign_descriptor(&mut desc)?;
        self.state.groups.insert(
            group_id.clone(),
            GroupState {
                descriptor: desc.clone(),
                accepted: true,
            },
        );
        let my = self.identity.userid.clone();
        for m in desc.members.iter().filter(|m| m.userid != my) {
            let mut inner = Inner::new("group_invite");
            inner.group_id = Some(group_id.clone());
            inner.revision = Some(1);
            inner.descriptor = Some(desc.clone());
            let _ = self.send_inner_to(&m.userid, inner).await;
        }
        Ok(group_id)
    }

    pub fn accept_group(&mut self, group_id: &str) -> Result<()> {
        let g = self.state.groups.get_mut(group_id).ok_or("unknown group")?;
        g.accepted = true;
        Ok(())
    }

    fn invite_nodes(&self) -> Vec<String> {
        self.nodes
            .iter()
            .take(MAX_INVITE_NODES)
            .map(|n| n.addr.clone())
            .collect()
    }

    /// Owner-side: mint a pasteable invite for a group this device owns.
    /// Pics are stripped (the signature excludes them, so it still
    /// verifies) to keep the code copyable.
    pub fn make_invite_group(&self, group_id: &str) -> Result<String> {
        let mut desc = self.own_group_desc(group_id)?;
        for m in desc.members.iter_mut() {
            m.pic_b64.clear();
        }
        Ok(InviteCode {
            v: 1,
            kind: "group".to_string(),
            nodes: self.invite_nodes(),
            descriptor: Some(desc),
            server: None,
        }
        .encode())
    }

    /// Owner-side: mint a pasteable invite for a server this device owns.
    /// Unsigned fields (pic, description, default channel, categories)
    /// are stripped too: a pasted code has no envelope sender to vouch
    /// for them, and the owner re-syncs them on the next server update.
    pub fn make_invite_server(&self, server_id: &str) -> Result<String> {
        let mut desc = self.own_server_desc(server_id)?;
        for m in desc.members.iter_mut() {
            m.pic_b64.clear();
        }
        desc.pic_b64.clear();
        desc.description.clear();
        desc.default_group_id.clear();
        for g in desc.groups.iter_mut() {
            g.category.clear();
        }
        Ok(InviteCode {
            v: 1,
            kind: "rack".to_string(),
            nodes: self.invite_nodes(),
            descriptor: None,
            server: Some(desc),
        }
        .encode())
    }

    /// Verify an invite's claimed owner without an envelope sender: the
    /// owner's member entry must carry the claimed signer key and that
    /// key pair must derive the owner userid (same binding as
    /// `owner_bound`, minus the pinned-contact half a pasted code
    /// cannot have).
    fn verify_invite_owner(
        owner_userid: &str,
        owner_signer: &SignerPublic,
        members: &[GroupMember],
    ) -> Result<()> {
        let Some(owner) = members.iter().find(|m| m.userid == owner_userid) else {
            return Err("invite owner is not a member".into());
        };
        if owner.signer_public != *owner_signer
            || derive_userid(&owner.signer_public, &owner.recipient_public) != owner_userid
        {
            return Err("invite owner keys do not match the owner".into());
        }
        if !members_sane(members) {
            return Err("invite member list is invalid".into());
        }
        Ok(())
    }

    fn verify_invite_sig(
        owner_signer: &SignerPublic,
        signing_bytes: &[u8],
        sig_ed_b64: &str,
        sig_pq_b64: &str,
    ) -> Result<()> {
        let ed_sig = xsro_rs::b64u_decode_strict(sig_ed_b64).unwrap_or_default();
        let pq_sig = xsro_rs::b64u_decode_strict(sig_pq_b64).unwrap_or_default();
        xsro_rs::verify_bytes(owner_signer, signing_bytes, &ed_sig, &pq_sig)
            .map_err(|_| "invite signature does not verify".to_string())
    }

    /// Parse-free validation shared by preview and redeem. Never trusts
    /// the code until signature, owner binding, membership of *me*, and
    /// owner-pin/revision monotonicity (vs known state) all pass.
    fn validate_invite(&self, code: &InviteCode) -> Result<InvitePreview> {
        let my = &self.identity.userid;
        let owner_name = |uid: &str| {
            self.state
                .contacts
                .get(uid)
                .map(|c| c.name.clone())
                .unwrap_or_default()
        };
        match code.kind.as_str() {
            "group" => {
                let desc = code
                    .descriptor
                    .as_ref()
                    .ok_or("group invite missing descriptor")?;
                if desc.owner_userid == *my {
                    return Err("this invite is for a group you own".into());
                }
                Self::verify_invite_owner(
                    &desc.owner_userid,
                    &desc.owner_signer_public,
                    &desc.members,
                )?;
                Self::verify_invite_sig(
                    &desc.owner_signer_public,
                    &desc.signing_bytes(),
                    &desc.sig_ed_b64,
                    &desc.sig_pq_b64,
                )?;
                if desc.member(my).is_none() {
                    return Err(
                        "this invite does not list you as a member — ask the owner to add you first"
                            .into(),
                    );
                }
                let (known, accepted) = match self.state.groups.get(&desc.group_id) {
                    Some(g) => {
                        if g.descriptor.owner_userid != desc.owner_userid {
                            return Err("invite claims a different group owner".into());
                        }
                        if desc.revision < g.descriptor.revision {
                            return Err("this invite is stale".into());
                        }
                        (true, g.accepted)
                    }
                    None => (false, false),
                };
                Ok(InvitePreview {
                    kind: "group".to_string(),
                    id: desc.group_id.clone(),
                    name: desc.name.clone(),
                    owner_userid: desc.owner_userid.clone(),
                    owner_name: owner_name(&desc.owner_userid),
                    nodes: code.nodes.clone(),
                    member_count: desc.members.len(),
                    revision: desc.revision,
                    already_known: known,
                    accepted,
                })
            }
            "rack" | "server" => {
                let desc = code
                    .server
                    .as_ref()
                    .ok_or("server invite missing descriptor")?;
                if desc.owner_userid == *my {
                    return Err("this invite is for a server you own".into());
                }
                Self::verify_invite_owner(
                    &desc.owner_userid,
                    &desc.owner_signer_public,
                    &desc.members,
                )?;
                Self::verify_invite_sig(
                    &desc.owner_signer_public,
                    &desc.signing_bytes(),
                    &desc.sig_ed_b64,
                    &desc.sig_pq_b64,
                )?;
                if desc.member(my).is_none() {
                    return Err(
                        "this invite does not list you as a member — ask the owner to add you first"
                            .into(),
                    );
                }
                let (known, accepted) = match self.state.servers.get(&desc.server_id) {
                    Some(r) => {
                        if r.descriptor.owner_userid != desc.owner_userid {
                            return Err("invite claims a different server owner".into());
                        }
                        if desc.revision < r.descriptor.revision {
                            return Err("this invite is stale".into());
                        }
                        (true, r.accepted)
                    }
                    None => (false, false),
                };
                Ok(InvitePreview {
                    kind: "server".to_string(),
                    id: desc.server_id.clone(),
                    name: desc.name.clone(),
                    owner_userid: desc.owner_userid.clone(),
                    owner_name: owner_name(&desc.owner_userid),
                    nodes: code.nodes.clone(),
                    member_count: desc.members.len(),
                    revision: desc.revision,
                    already_known: known,
                    accepted,
                })
            }
            _ => Err("unknown invite kind".into()),
        }
    }

    pub fn preview_invite(&self, encoded: &str) -> Result<InvitePreview> {
        let code = InviteCode::decode(encoded)?;
        self.validate_invite(&code)
    }

    /// Redeem a pasted invite: verify, seed every member as a pending
    /// contact (group fan-out encrypts per member contact, and a fresh
    /// install has none), store the group/server as a pending invite, and
    /// merge the carried node addresses into this device's relay list.
    /// Returns the preview plus the node addresses newly added (the
    /// backend persists those to nodes.json). Joining itself stays the
    /// existing accept flow, so a server redeem still tells the owner via
    /// `rack_accepted` on accept and the owner re-syncs channels.
    pub fn redeem_invite(&mut self, encoded: &str) -> Result<InviteRedeem> {
        let code = InviteCode::decode(encoded)?;
        let preview = self.validate_invite(&code)?;
        match code.kind.as_str() {
            "group" => {
                let desc = code.descriptor.clone().expect("validated");
                let my_userid = self.identity.userid.clone();
                for m in desc.members.iter().filter(|m| m.userid != my_userid) {
                    self.ensure_member_contact(m);
                }
                let accepted = self
                    .state
                    .groups
                    .get(&desc.group_id)
                    .map(|g| g.accepted)
                    .unwrap_or(false);
                self.state.groups.insert(
                    desc.group_id.clone(),
                    GroupState {
                        descriptor: desc,
                        accepted,
                    },
                );
            }
            "rack" | "server" => {
                let desc = code.server.clone().expect("validated");
                let my_userid = self.identity.userid.clone();
                for m in desc.members.iter().filter(|m| m.userid != my_userid) {
                    self.ensure_member_contact(m);
                }
                let accepted = self
                    .state
                    .servers
                    .get(&desc.server_id)
                    .map(|r| r.accepted)
                    .unwrap_or(false);
                self.state.servers.insert(
                    desc.server_id.clone(),
                    crate::state::ServerState {
                        descriptor: desc,
                        accepted,
                    },
                );
            }
            _ => unreachable!("validate_invite rejects other kinds"),
        }
        let mut nodes_added = Vec::new();
        for addr in &code.nodes {
            if !self.nodes.iter().any(|n| n.addr == *addr) {
                self.nodes.push(RelayNode {
                    id: addr.clone(),
                    addr: addr.clone(),
                });
                nodes_added.push(addr.clone());
            }
        }
        Ok(InviteRedeem {
            preview,
            nodes_added,
        })
    }

    pub async fn add_member(&mut self, group_id: &str, userid: &str) -> Result<()> {
        let mut desc = self.own_group_desc(group_id)?;
        if desc.member(userid).is_some() {
            return Err("already a member".into());
        }
        desc.members.push(self.member_from_contact(userid)?);
        desc.revision += 1;
        self.sign_descriptor(&mut desc)?;
        self.state.groups.insert(
            group_id.to_string(),
            GroupState {
                descriptor: desc.clone(),
                accepted: true,
            },
        );
        self.fanout_descriptor(&desc, Some(userid)).await;
        Ok(())
    }

    pub async fn remove_member(&mut self, group_id: &str, userid: &str) -> Result<()> {
        let mut desc = self.own_group_desc(group_id)?;
        if userid == desc.owner_userid {
            return Err("cannot remove the owner".into());
        }
        desc.members.retain(|m| m.userid != userid);
        desc.revision += 1;
        self.sign_descriptor(&mut desc)?;
        self.state.groups.insert(
            group_id.to_string(),
            GroupState {
                descriptor: desc.clone(),
                accepted: true,
            },
        );
        self.fanout_descriptor(&desc, None).await;
        Ok(())
    }

    pub async fn rename_group(&mut self, group_id: &str, name: &str) -> Result<()> {
        let mut desc = self.own_group_desc(group_id)?;
        desc.name = name.to_string();
        desc.revision += 1;
        self.sign_descriptor(&mut desc)?;
        self.state.groups.insert(
            group_id.to_string(),
            GroupState {
                descriptor: desc.clone(),
                accepted: true,
            },
        );
        self.fanout_descriptor(&desc, None).await;
        // Keep server channel refs in sync with the new name (servers we own).
        let new_name = desc.name.clone();
        let server_ids: Vec<String> = self
            .state
            .servers
            .values()
            .filter(|r| {
                r.descriptor.owner_userid == self.identity.userid
                    && r.descriptor.groups.iter().any(|g| g.group_id == group_id)
            })
            .map(|r| r.descriptor.server_id.clone())
            .collect();
        for rid in server_ids {
            if let Ok(mut rdesc) = self.own_server_desc(&rid) {
                for g in rdesc.groups.iter_mut().filter(|g| g.group_id == group_id) {
                    g.name = new_name.clone();
                }
                let _ = self.update_server(rdesc).await;
            }
        }
        Ok(())
    }

    pub async fn leave_group(&mut self, group_id: &str) -> Result<()> {
        let desc = self
            .state
            .groups
            .get(group_id)
            .map(|g| g.descriptor.clone())
            .ok_or("unknown group")?;
        self.state.groups.remove(group_id);
        if desc.owner_userid != self.identity.userid {
            let mut inner = Inner::new("group_leave");
            inner.group_id = Some(group_id.to_string());
            let _ = self.send_inner_to(&desc.owner_userid, inner).await;
        }
        Ok(())
    }

    pub async fn send_group(&mut self, group_id: &str, body: &str) -> Result<String> {
        self.send_group_rich(group_id, body, None, None, None, Vec::new())
            .await
    }

    pub async fn send_group_rich(
        &mut self,
        group_id: &str,
        body: &str,
        reply_to_id: Option<&str>,
        file: Option<FileData>,
        forward_from: Option<String>,
        mentions: Vec<String>,
    ) -> Result<String> {
        let desc = self
            .state
            .groups
            .get(group_id)
            .filter(|g| g.accepted)
            .map(|g| g.descriptor.clone())
            .ok_or("unknown/unaccepted group")?;
        let mut inner = Inner::new("group_msg");
        inner.body = Some(body.to_string());
        inner.group_id = Some(group_id.to_string());
        inner.revision = Some(desc.revision);
        inner.file = file.clone();
        inner.forward_from = forward_from.clone();
        if !mentions.is_empty() {
            inner.mentions = Some(mentions.clone());
        }
        self.apply_reply(&mut inner, reply_to_id);
        let msgid = new_local_id();
        inner.client_msg_id = Some(msgid.clone());
        let mut h = hist(
            msgid.clone(),
            "out",
            Some(self.identity.userid.clone()),
            body.to_string(),
        );
        h.reply_to = inner.reply_to.clone();
        h.reply_from = inner.reply_from.clone();
        h.reply_body = inner.reply_body.clone();
        h.forward_from = forward_from;
        h.file = file;
        h.mentions = mentions;
        self.state.push_history(&format!("group:{group_id}"), h);
        let my = self.identity.userid.clone();
        let rcpts: Vec<String> = desc
            .members
            .iter()
            .map(|m| m.userid.clone())
            .filter(|u| u != &my)
            .collect();
        self.fanout(&rcpts, inner).await;
        Ok(msgid)
    }

    pub async fn mark_read(&mut self, conv: &str) -> Result<()> {
        let msgs: Vec<(String, String)> = self
            .state
            .history
            .get(conv)
            .map(|v| {
                v.iter()
                    .filter(|m| m.dir == "in" && !m.read)
                    .filter_map(|m| m.from_userid.clone().map(|f| (m.id.clone(), f)))
                    .collect()
            })
            .unwrap_or_default();
        if let Some(v) = self.state.history.get_mut(conv) {
            for m in v.iter_mut() {
                if m.dir == "in" {
                    m.read = true;
                }
            }
        }
        for (msgid, from) in msgs {
            let mut inner = Inner::new("receipt");
            inner.ack_for = Some(msgid);
            if let Some(gid) = conv.strip_prefix("group:") {
                inner.group_id = Some(gid.to_string());
            }
            let _ = self.send_inner_to(&from, inner).await;
        }
        Ok(())
    }

    /// Send a sealed friend request (carrying my contact card) to `userid`.
    /// Works when we already know their keys (contact, or a group member
    /// from a signed descriptor); the latter creates a pending contact.
    /// Push my current card (with profile pic) to every contact so picture
    /// changes/removals propagate without re-exchanging cards.
    pub async fn broadcast_profile_update(&mut self) {
        let mut card = self.identity.card(Some(self.state.display_name.clone()));
        card.pic_b64 = self.state.profile_pic_b64.clone();
        let targets: Vec<String> = self.state.contacts.keys().cloned().collect();
        for uid in targets {
            let mut inner = Inner::new("profile_update");
            inner.card = Some(card.clone());
            let _ = self.send_inner_to(&uid, inner).await;
        }
    }

    pub async fn send_friend_request(&mut self, userid: &str) -> Result<()> {
        if userid == self.identity.userid {
            return Err("cannot send a friend request to yourself".into());
        }
        if !self.state.contacts.contains_key(userid) {
            let mut found: Option<GroupMember> = None;
            for g in self.state.groups.values() {
                if let Some(m) = g.descriptor.member(userid) {
                    found = Some(m.clone());
                    break;
                }
            }
            let m = found.ok_or("no keys for this user — exchange contact cards first")?;
            self.state.contacts.insert(
                userid.to_string(),
                Contact {
                    userid: userid.to_string(),
                    name: String::new(),
                    recipient_public: m.recipient_public,
                    signer_public: m.signer_public,
                    pending: true,
                    pic_b64: m.pic_b64.clone(),
                },
            );
        }
        let mut inner = Inner::new("friend_request");
        let mut card = self.identity.card(Some(self.state.display_name.clone()));
        card.pic_b64 = self.state.profile_pic_b64.clone();
        inner.card = Some(card);
        self.send_inner_to(userid, inner).await?;
        Ok(())
    }

    /// Accept an inbound friend request: pin their card as a contact (or
    /// promote a pending one) and tell them so their pending state clears.
    pub async fn accept_friend_request(&mut self, userid: &str) -> Result<()> {
        let pos = self
            .state
            .friend_requests
            .iter()
            .position(|r| r.userid == userid)
            .ok_or("no such friend request")?;
        let req = self.state.friend_requests.remove(pos);
        match self.state.contacts.get_mut(userid) {
            Some(c) => {
                c.recipient_public = req.card.recipient_public.clone();
                c.signer_public = req.card.signer_public.clone();
                c.pending = false;
                if !req.card.pic_b64.is_empty() {
                    c.pic_b64 = req.card.pic_b64.clone();
                }
                if c.name.is_empty() {
                    c.name = req.name.clone();
                }
            }
            None => {
                self.state.contacts.insert(
                    userid.to_string(),
                    Contact::from_card(req.card.clone(), String::new()),
                );
            }
        }
        let _ = self
            .send_inner_to(userid, Inner::new("friend_accepted"))
            .await;
        Ok(())
    }

    pub fn decline_friend_request(&mut self, userid: &str) {
        self.state.friend_requests.retain(|r| r.userid != userid);
    }
}

/// Every descriptor member must be who they claim: unique userids, capped
/// count/pic size, and keys that actually derive the userid. Stops a
/// malicious owner seeding victim-userid + attacker keys (which the
/// friend-request flow would otherwise pin as a trusted contact).
fn members_sane(members: &[GroupMember]) -> bool {
    if members.is_empty() || members.len() > 256 {
        return false;
    }
    let mut seen = HashSet::new();
    members.iter().all(|m| {
        seen.insert(m.userid.clone())
            && m.pic_b64.len() <= 700_000
            && derive_userid(&m.signer_public, &m.recipient_public) == m.userid
    })
}

/// Bind a descriptor's claimed owner to the authenticated envelope sender:
/// the sender must be the owner, the owner's member entry must carry the
/// signer key the descriptor claims (and that the envelope was pinned to),
/// and that key pair must actually derive the owner userid. Without this
/// any contact could forge descriptors for groups/servers they don't own.
fn owner_bound(
    from: &str,
    contact: &Contact,
    owner_userid: &str,
    owner_signer: &SignerPublic,
    members: &[GroupMember],
) -> bool {
    if from != owner_userid {
        return false;
    }
    let Some(owner) = members.iter().find(|m| m.userid == owner_userid) else {
        return false;
    };
    owner.signer_public == *owner_signer
        && owner.signer_public == contact.signer_public
        && owner.recipient_public == contact.recipient_public
        && derive_userid(&owner.signer_public, &owner.recipient_public) == owner_userid
}

fn toggle_flag(list: &mut Vec<String>, value: &str, on: bool) {
    if on {
        if !list.iter().any(|v| v == value) {
            list.push(value.to_string());
        }
    } else {
        list.retain(|v| v != value);
    }
}
