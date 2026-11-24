//! Plausible-deniability decoy peer.
//!
//! When the user starts a session with the configured decoy code, a local
//! `DecoyPeerActor` answers the handshake, confirms the SAS, keeps the
//! isochronous 4096-byte heartbeat and exchanges plausible generic work
//! messages. Protocol-level traffic is indistinguishable from a real room.

use std::time::Duration;

use phantom_crypto::pq_ratchet::{
    RatchetCell, CELL_CHAT_MSG, CELL_FILE_COMPLETE, CELL_SAS_CONFIRM,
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
            let _ = send_chat(&sender, CELL_SAS_CONFIRM, b"sas-ok").await;
            let _ = send_chat(&sender, CELL_CHAT_MSG, b"status: online").await;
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
                        CELL_CHAT_MSG => {
                            let _ = send_chat(&sender, CELL_CHAT_MSG, b"ack").await;
                        }
                        _ => {}
                    }
                }
            }

            let mut heartbeat = tokio::time::interval(Duration::from_secs(2));
            loop {
                tokio::select! {
                    cell = receiver.recv() => {
                        let Ok(cell) = cell else { break; };
                        if cell.cell_type == CELL_CHAT_MSG {
                            let _ = send_chat(&sender, CELL_CHAT_MSG, b"ack").await;
                        }
                    }
                    _ = heartbeat.tick() => {
                        let _ = send_chat(&sender, CELL_CHAT_MSG, b"status: working").await;
                    }
                }
            }
        });

        DecoyTasks { tunnel, actor }
    }
}

async fn send_chat(sender: &TunnelSender, cell_type: u8, payload: &[u8]) -> Result<(), NetError> {
    let cell =
        RatchetCell::new(cell_type, 0, payload.to_vec()).map_err(|_| NetError::RatchetFailed)?;
    sender.send(cell).await
}
