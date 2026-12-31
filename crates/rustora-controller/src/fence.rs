//! Store-enforced leader fencing for controller mutations.

use std::sync::Arc;

use rustora_core::{ResourceVersion, Result, RustoraError};
use rustora_state::{
    CompareAndSwap, ResourceKey, StateStore, StateTransaction, StateTxnCondition, StateTxnOp,
};

/// Fencing token captured while this instance holds the election key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FencingToken {
    pub election_key: ResourceKey,
    pub revision: ResourceVersion,
}

/// Applies object mutations only when the election key still has the captured revision.
#[derive(Clone, Debug)]
pub struct FencedStore {
    store: Arc<dyn StateStore>,
    token: FencingToken,
}

impl FencedStore {
    #[must_use]
    pub fn new(store: Arc<dyn StateStore>, token: FencingToken) -> Self {
        Self { store, token }
    }

    #[must_use]
    pub fn store(&self) -> &Arc<dyn StateStore> {
        &self.store
    }

    #[must_use]
    pub fn token(&self) -> &FencingToken {
        &self.token
    }

    pub async fn put(
        &self,
        key: &ResourceKey,
        payload: Vec<u8>,
        cas: CompareAndSwap,
    ) -> Result<ResourceVersion> {
        let mut conditions = vec![StateTxnCondition::ModRevisionEquals {
            key: self.token.election_key.clone(),
            revision: self.token.revision,
        }];
        match cas {
            CompareAndSwap::MustNotExist => {
                conditions.push(StateTxnCondition::KeyNotExists(key.clone()));
            }
            CompareAndSwap::ExpectedVersion(revision) => {
                conditions.push(StateTxnCondition::ModRevisionEquals {
                    key: key.clone(),
                    revision,
                });
            }
        }
        self.store
            .transact(StateTransaction {
                conditions,
                operations: vec![StateTxnOp::Put {
                    key: key.clone(),
                    payload,
                }],
            })
            .await
            .map_err(|err| map_fence_error(err, &self.token))
    }

    pub async fn delete(
        &self,
        key: &ResourceKey,
        expected_version: ResourceVersion,
    ) -> Result<ResourceVersion> {
        self.store
            .transact(StateTransaction {
                conditions: vec![
                    StateTxnCondition::ModRevisionEquals {
                        key: self.token.election_key.clone(),
                        revision: self.token.revision,
                    },
                    StateTxnCondition::ModRevisionEquals {
                        key: key.clone(),
                        revision: expected_version,
                    },
                ],
                operations: vec![StateTxnOp::Delete { key: key.clone() }],
            })
            .await
            .map_err(|err| map_fence_error(err, &self.token))
    }
}

fn map_fence_error(err: RustoraError, token: &FencingToken) -> RustoraError {
    if err.code() == rustora_core::ErrorCode::Conflict {
        RustoraError::failed_precondition(
            "controller write rejected by leader fence or resource CAS",
        )
        .with_detail("fencing_revision", token.revision.as_u64().to_string())
    } else {
        err
    }
}
