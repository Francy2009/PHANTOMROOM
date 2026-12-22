//! Plausible-deniability decoy peer.
//!
//! When the user starts a session with the configured decoy code, a local
//! `DecoyPeerActor` answers the handshake, confirms the SAS, keeps the
//! isochronous 4096-byte heartbeat and exchanges plausible generic work
//! messages. Protocol-level traffic is indistinguishable from a real room.

use std::time::Duration;

use phantom_crypto::pq_ratchet::{
    RatchetCell, CELL_CHAT_MSG, CELL_CHAT_RECEIPT, CELL_FILE_COMPLETE, CELL_SAS_CONFIRM,
};
use phantom_wasm_cdr::CdrKind;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::file_transfer::FileTransfer;
use crate::isochronous::{
    IsochronousTunnel, MetronomeGear, TunnelConfig, TunnelRole, TunnelSender, TunnelTasks,
};
use crate::NetError;

/// Number of innocuous documents offered by the decoy peer.
pub const DECOY_DOCUMENT_COUNT: usize = 2;

const DECOY_DOCUMENTS: [(&str, &str); DECOY_DOCUMENT_COUNT] = [
    (
        "quarterly-report.txt",
        "Q3 status: all systems nominal.\nNext review: Friday.\n",
    ),
    (
        "meeting-notes.txt",
        "Agenda: sync, review, next steps.\nOwner: operations.\n",
    ),
];

/// Time between two messages that the decoy peer writes by itself.
const HEARTBEAT: Duration = Duration::from_secs(60);

/// Decoy peer background tasks.
pub struct DecoyTasks {
    tunnel: TunnelTasks,
    actor: tokio::task::JoinHandle<()>,
}

impl DecoyTasks {
    /// Stops the tunnel and the decoy actor.
    pub fn abort(&self) {
        self.tunnel.abort();
        self.actor.abort();
    }
}

impl Drop for DecoyTasks {
    fn drop(&mut self) {
        // Dropping the handle must not leave the decoy peer running.
        self.abort();
    }
}

/// Plausible-deniability decoy peer.
pub struct DecoyPeerActor;

impl DecoyPeerActor {
    /// Starts the decoy peer over an already-authenticated stream.
    pub fn spawn<S>(stream: S, root_key: [u8; 32], gear: MetronomeGear) -> DecoyTasks
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (connection, tunnel) = IsochronousTunnel::spawn(
            stream,
            root_key,
            TunnelRole::Responder,
            TunnelConfig {
                gear,
                frame_observer: None,
            },
        );
        let (sender, mut receiver) = connection.split();

        let actor = tokio::spawn(async move {
            let mut chat = Chat {
                sender: &sender,
                sent: 0,
                shown: 0,
            };
            let _ = send(&sender, CELL_SAS_CONFIRM, 0, b"sas-ok").await;
            // Like a real person, who cannot write before both have confirmed:
            // what comes earlier is dropped, and would be reported as missing.
            loop {
                match receiver.recv().await {
                    Ok(cell) if cell.cell_type == CELL_SAS_CONFIRM => break,
                    Ok(_) => {}
                    Err(_) => return,
                }
            }
            chat.say(b"status: online").await;
            for (name, text) in DECOY_DOCUMENTS {
                let _ = FileTransfer::send_unacknowledged(
                    &sender,
                    TunnelRole::Responder,
                    name,
                    CdrKind::Text,
                    text.as_bytes(),
                )
                .await;
                loop {
                    let Ok(cell) = receiver.recv().await else {
                        return;
                    };
                    match cell.cell_type {
                        CELL_FILE_COMPLETE => break,
                        CELL_CHAT_MSG => chat.answer().await,
                        _ => {}
                    }
                }
            }

            let mut heartbeat = tokio::time::interval(HEARTBEAT);
            loop {
                tokio::select! {
                    cell = receiver.recv() => {
                        let Ok(cell) = cell else { break; };
                        if cell.cell_type == CELL_CHAT_MSG {
                            chat.answer().await;
                        }
                    }
                    _ = heartbeat.tick() => {
                        chat.say(b"status: working").await;
                    }
                }
            }
        });

        DecoyTasks { tunnel, actor }
    }
}

/// The messages of the conversation, numbered as those of a real person.
struct Chat<'a> {
    sender: &'a TunnelSender,
    sent: u32,
    shown: u64,
}

impl Chat<'_> {
    async fn say(&mut self, text: &[u8]) {
        self.sent = self.sent.wrapping_add(1);
        let _ = send(self.sender, CELL_CHAT_MSG, self.sent, text).await;
    }

    /// Confirms a message and answers it.
    async fn answer(&mut self) {
        self.shown += 1;
        let _ = send(self.sender, CELL_CHAT_RECEIPT, 0, &self.shown.to_le_bytes()).await;
        self.say(b"ack").await;
    }
}

async fn send(
    sender: &TunnelSender,
    cell_type: u8,
    stream_id: u32,
    payload: &[u8],
) -> Result<(), NetError> {
    let cell = RatchetCell::new(cell_type, stream_id, payload.to_vec())
        .map_err(|_| NetError::RatchetFailed)?;
    sender.send(cell).await
}
