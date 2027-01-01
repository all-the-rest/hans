//! Internal idle-only consumer of durable text operation receipts. The
//! normal reserved turn owns dispatch and events; duplicates never reach the
//! provider. No HTTP route or autonomous worker is introduced.

use super::Agent;
use crate::queue_run_store::{RunClaim, RunReceipt, RunReceiptError, RunReceiptStatus};
use crate::queue_store::QueueError;
use serde_json::Value;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

struct Reservation<'a> {
    agent: &'a Agent,
    session_id: &'a str,
    token: u64,
    cancel: Arc<AtomicBool>,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.agent.end_turn(self.session_id, &self.cancel);
        self.agent.clear_turn_explicit(self.session_id);
        self.agent.release(self.session_id, self.token);
    }
}

impl Agent {
    /// Not a client submission API. While busy it accepts no new operation;
    /// the caller retains unsent text. A prior receipt can be read during a
    /// turn. Uncertain started outcomes are never replayed.
    pub fn run_accepted_operation(
        &self,
        session_id: &str,
        username: &str,
        operation_id: &str,
        text: &str,
        model: Option<&str>,
        emit: &mut dyn FnMut(&Value) -> bool,
    ) -> Result<RunReceipt, RunReceiptError> {
        self.run_accepted_operation_with_ack(
            session_id,
            username,
            operation_id,
            text,
            model,
            &mut |_| {},
            emit,
        )
    }

    /// The caller has explicitly requested one ordinary durable text turn.
    /// Acknowledgement observes a committed receipt and cannot cancel the
    /// accepted operation. Existing receipts return without calling it.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run_accepted_operation_with_ack(
        &self,
        session_id: &str,
        username: &str,
        operation_id: &str,
        text: &str,
        model: Option<&str>,
        acknowledge: &mut dyn FnMut(&RunReceipt),
        emit: &mut dyn FnMut(&Value) -> bool,
    ) -> Result<RunReceipt, RunReceiptError> {
        let session = self
            .store
            .get_session(session_id, username)
            .map_err(QueueError::Store)?
            .ok_or(QueueError::NotFound)?;
        if let Some(previous) =
            self.store
                .run_receipt(username, session_id, operation_id, text, model)?
        {
            return Ok(previous);
        }
        let token = self.reserve(session_id).ok_or(RunReceiptError::Busy)?;
        let cancel = self.begin_turn(session_id);
        let _reservation = Reservation {
            agent: self,
            session_id,
            token,
            cancel: cancel.clone(),
        };
        // A competing accepted operation can finish between the first
        // lookup and reservation. Return its receipt before any recovery.
        if let Some(previous) =
            self.store
                .run_receipt(username, session_id, operation_id, text, model)?
        {
            return Ok(previous);
        }
        // Reload the actual owned session after acquiring the reservation.
        let session = self
            .store
            .get_session(&session.id, username)
            .map_err(QueueError::Store)?
            .ok_or(QueueError::NotFound)?;
        if self.session_paused(session_id).map_err(QueueError::Store)? {
            return Err(RunReceiptError::Paused);
        }
        self.resolve_model(&session, username, model)
            .map_err(|_| RunReceiptError::UnavailableModel)?;
        // Preserve the normal turn's recovery-before-user ordering. Only
        // unknown-outcome notes are recovered here, never tool execution.
        self.recover_interrupted_tool_calls(&session, username)
            .map_err(QueueError::Store)?;
        let (receipt, message) = match self.store.claim_run_receipt(
            username,
            session_id,
            operation_id,
            text,
            model,
            self.app_config.queue_max_depth,
        )? {
            RunClaim::Existing(previous) => return Ok(previous),
            RunClaim::Started(receipt, message) => (receipt, message),
        };
        acknowledge(&receipt);
        let job_id = self.job_begin(&session, username, 0);
        // Match ordinary streamed turn ordering: after-turn frames precede
        // the terminal frame. Keep the reservation until receipt settlement.
        let mut terminal = None;
        let result = {
            let mut relay = |event: &Value| {
                if event["type"] == "done" {
                    terminal = Some(event.clone());
                    return true;
                }
                emit(event)
            };
            let result = self.run_unlocked_with_message(
                &session,
                username,
                text,
                &mut relay,
                &cancel,
                0,
                model.map(str::to_string),
                &crate::run_pins::RunPins::default(),
                Some(message),
            );
            self.job_finish(&job_id, &result);
            // Same ordinary after-turn hooks as the streamed HTTP turn. The
            // reservation remains held and the receipt stays nonterminal until
            // notes have been emitted. Ancillary plugin failures remain notes.
            if result.is_ok() {
                for note in self.plugins.after_turn(
                    &self.store,
                    &self.sandbox,
                    &session,
                    &mut relay,
                    self.app_config.queue_max_depth,
                    Some(cancel.clone()),
                ) {
                    let _ = crate::plugin_session::emit_note(
                        &self.store,
                        &session,
                        username,
                        &note,
                        &mut relay,
                    );
                }
            }
            result
        };
        if let Some(done) = terminal {
            let _ = emit(&done);
        }
        let status = match result {
            Ok(_) if cancel.load(Ordering::Relaxed) => RunReceiptStatus::Interrupted,
            Ok(_) => RunReceiptStatus::Completed,
            Err(error)
                if cancel.load(Ordering::Relaxed)
                    || error == "aborted"
                    || error == "client disconnected" =>
            {
                RunReceiptStatus::Interrupted
            }
            Err(_) => RunReceiptStatus::Failed,
        };
        self.store
            .finish_run_receipt(username, session_id, receipt, status)
    }
}
