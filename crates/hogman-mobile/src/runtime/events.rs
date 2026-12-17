//! Thread-safe native event callback registry with drain barrier preventing
//! use-after-free or races when unregistering, replacing, or dropping the runtime.

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex as StdMutex};
use std::thread::{self, ThreadId};

use super::types::{MobileEvent, MobileEventListener};

struct ListenerSlotState {
    closed: bool,
    in_flight: usize,
    active_threads: HashMap<ThreadId, usize>,
}

struct RegisteredListener {
    listener: Arc<dyn MobileEventListener>,
    state: StdMutex<ListenerSlotState>,
    drained: Condvar,
}

impl RegisteredListener {
    fn new(listener: Arc<dyn MobileEventListener>) -> Self {
        Self {
            listener,
            state: StdMutex::new(ListenerSlotState {
                closed: false,
                in_flight: 0,
                active_threads: HashMap::new(),
            }),
            drained: Condvar::new(),
        }
    }

    fn mark_closed(&self) {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        st.closed = true;
        self.drained.notify_all();
    }

    fn invoke(&self, event: &MobileEvent) {
        let tid = thread::current().id();
        {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if st.closed {
                return;
            }
            st.in_flight += 1;
            *st.active_threads.entry(tid).or_insert(0) += 1;
        }

        struct InFlightGuard<'a> {
            reg: &'a RegisteredListener,
            tid: ThreadId,
        }

        impl Drop for InFlightGuard<'_> {
            fn drop(&mut self) {
                let mut st = self
                    .reg
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                st.in_flight = st.in_flight.saturating_sub(1);
                if let Some(depth) = st.active_threads.get_mut(&self.tid) {
                    if *depth <= 1 {
                        st.active_threads.remove(&self.tid);
                    } else {
                        *depth -= 1;
                    }
                }
                if st.closed {
                    self.reg.drained.notify_all();
                }
            }
        }

        let _guard = InFlightGuard { reg: self, tid };
        self.listener.on_event(event);
    }

    fn wait_drained(&self) {
        let tid = thread::current().id();
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        st.closed = true;
        loop {
            let own_depth = st.active_threads.get(&tid).copied().unwrap_or(0);
            if st.in_flight <= own_depth {
                break;
            }
            st = self
                .drained
                .wait(st)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }

    fn has_in_flight(&self) -> bool {
        let st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        st.in_flight > 0
    }
}

#[derive(Default)]
struct ListenerHubState {
    current: Option<Arc<RegisteredListener>>,
    retiring: Vec<Arc<RegisteredListener>>,
}

/// Thread-safe callback registry with a drain barrier guaranteeing that
/// unregistering (`None`), replacing, or destroying the runtime never returns
/// while any earlier callback invocation is still executing on another thread.
#[derive(Default)]
pub(super) struct ListenerHub {
    state: StdMutex<ListenerHubState>,
}

impl ListenerHub {
    pub(super) fn emit(&self, event: &MobileEvent) {
        let reg = {
            let guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.current.clone()
        };
        if let Some(reg) = reg {
            reg.invoke(event);
        }
    }

    pub(super) fn emit_all(&self, events: &[MobileEvent]) {
        for event in events {
            self.emit(event);
        }
    }

    pub(super) fn set_and_drain(&self, listener: Option<Arc<dyn MobileEventListener>>) {
        let new_reg = listener.map(|l| Arc::new(RegisteredListener::new(l)));
        let to_drain = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(old) = std::mem::replace(&mut guard.current, new_reg) {
                old.mark_closed();
                guard.retiring.push(old);
            }
            guard.retiring.clone()
        };

        for reg in to_drain {
            reg.wait_drained();
        }

        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retiring.retain(|reg| reg.has_in_flight());
    }
}
