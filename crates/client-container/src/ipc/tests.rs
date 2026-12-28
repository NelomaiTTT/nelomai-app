#![cfg(unix)]
use super::*;
use crate::{AuthBroker, RuntimeClientProfile};
use nelomai_client_api::{ClientApi, RuntimeTarget};
use nelomai_client_core::{CoreLocalStop, RuntimeAuthProvider, RuntimeStartPreflight};
use nelomai_client_storage::*;
use nelomai_client_tunnel::{TunnelController, TunnelError, TunnelStartRequest, TunnelStatus};
use nelomai_contracts::{Platform, RuntimeSlot};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Mutex,
};
use tokio::io::AsyncWriteExt;

// Poll exactly to the next real async boundary; no task abort or scheduler
// timing may stand in for the broker's own post-wait validation.
async fn poll_pending<T>(future: std::pin::Pin<&mut impl std::future::Future<Output = T>>) {
    let mut future = future;
    std::future::poll_fn(|cx| {
        assert!(future.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
}

#[tokio::test]
async fn dropping_inflight_access_closes_real_auth_channel_but_completed_access_does_not() {
    for cancel in [false, true] {
        let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), true);
        fixture
            .parent
            .admit_empty_current(&fixture.broker)
            .await
            .unwrap();
        fixture.client.access(None).await.unwrap();
        let held = crate::auth_broker::hold_test_issuance(&fixture.broker).await;
        let mut access = Box::pin(fixture.client.access(None));
        poll_pending(access.as_mut()).await;
        if cancel {
            drop(access);
            drop(held);
            let result = fixture.client.access(None).await;
            assert!(
                matches!(
                    result,
                    Err(nelomai_client_core::CoreError::AuthRecoveryRequired)
                ),
                "{result:?}"
            );
        } else {
            drop(held);
            access.await.unwrap();
            fixture.client.access(None).await.unwrap();
        }
    }
}

async fn queued_remote_issuance_is_cancelled(login: bool, expire: bool) {
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let router = axum::Router::new().fallback(move || {
        let observed = observed.clone();
        async move {
            observed.fetch_add(1, Ordering::SeqCst);
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        }
    });
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let fixture = Fixture::new(api, !login);
    let (stream, mut peer) = private_socketpair().unwrap();
    let owner = RemoteOwner::new(
        stream,
        LaunchBinding::fixture(
            RuntimeTarget {
                container_version: "0.2.16".into(),
                runtime_version: "0.2.16".into(),
                runtime_contract_version: 1,
                runtime_slot: RuntimeSlot::Stable,
            },
            "queued-peer",
        ),
        RuntimeClientProfile {
            platform: Platform::Macos,
            platform_version: None,
            architecture: "aarch64".into(),
        },
    )
    .unwrap();
    let (stamp, observation) = fixture.broker.observe_stamped().await.unwrap();
    let request = if login {
        AuthRequestV1::Login {
            stamp: Some(stamp),
            request: RuntimeLogin {
                login: "synthetic".into(),
                password: "synthetic".into(),
                device_name: "fixture".into(),
            },
            supports_login_rejection: false,
        }
    } else {
        AuthRequestV1::AccessToken {
            stamp: Some(stamp),
            stale: observation.access,
        }
    };
    let held = crate::auth_broker::hold_test_issuance(&fixture.broker).await;
    let before = fixture.auth.load().unwrap();
    let deadline = Instant::now() + REQUEST_BUDGET;
    let work = owner.request(&fixture.broker, 500, request, deadline);
    tokio::pin!(work);
    poll_pending(work.as_mut()).await;
    let control = read_frame(&mut peer, deadline).await.unwrap();
    let ack = match control.message {
        MessageV1::Control(ControlV1::Prepare { incarnation }) => ControlAckV1::Prepared {
            lease: PreparedLease {
                incarnation,
                request: control.id,
                cancel_generation: 0,
            },
        },
        MessageV1::Control(ControlV1::CheckScope { .. }) => ControlAckV1::Done,
        _ => panic!("expected issuance prerequisite"),
    };
    remote::acknowledge_test_control(&owner, control.id, ack);
    // ACK is already resolved, so this poll reaches the held issuance mutex.
    poll_pending(work.as_mut()).await;
    if expire {
        tokio::time::advance(REQUEST_BUDGET).await;
    } else {
        owner.revoke_peer();
    }
    drop(held);
    assert!(work.await.is_err());
    assert_eq!(
        fixture.auth.load().unwrap(),
        before,
        "queued cancelled request must not persist a protected ticket"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "queued cancelled request must not dispatch HTTP"
    );
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn revoked_peer_cannot_issue_queued_login() {
    queued_remote_issuance_is_cancelled(true, false).await;
}
#[tokio::test(start_paused = true)]
async fn revoked_peer_cannot_issue_queued_refresh() {
    queued_remote_issuance_is_cancelled(false, false).await;
}
#[tokio::test(start_paused = true)]
async fn expired_peer_cannot_issue_queued_login() {
    queued_remote_issuance_is_cancelled(true, true).await;
}

#[tokio::test]
async fn cleanup_snapshot_requires_live_child_writer_lease_over_private_channel() {
    let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), true);
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    let deadline = Instant::now() + REQUEST_BUDGET;
    let lease = fixture.parent.prepare(deadline).await.unwrap();
    let requested_scope = fixture.record.cleanup_snapshot().unwrap().auth_scope;
    let reply = fixture
        .parent
        .control(
            ControlV1::CleanupSourceSnapshot {
                lease: lease.clone(),
                scope: requested_scope.clone(),
            },
            deadline,
        )
        .await
        .unwrap();
    let snapshot = match reply {
        ControlAckV1::CleanupSnapshot { snapshot } => snapshot,
        _ => panic!("expected actual runtime cleanup snapshot"),
    };
    assert_eq!(snapshot.slot, RuntimeSlot::Stable);
    assert_eq!(snapshot.runtime_version, "0.2.16");
    assert_eq!(
        snapshot
            .auth_scope
            .as_ref()
            .unwrap()
            .identity
            .session_generation,
        Some(1)
    );
    assert!(snapshot.lease_ids.is_empty());
    fixture.child.abort(&lease);
    assert!(fixture
        .parent
        .control(
            ControlV1::CleanupSourceSnapshot {
                lease,
                scope: requested_scope
            },
            deadline
        )
        .await
        .is_err());
    assert_eq!(fixture.record.cleanup_snapshot().unwrap(), snapshot);
}

#[tokio::test]
async fn cleanup_cannot_bind_foreign_runtime_or_mutate_without_held_lease() {
    let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), true);
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    let snapshot = fixture.record.cleanup_snapshot().unwrap();
    let deadline = Instant::now() + REQUEST_BUDGET;
    let lease = fixture.parent.prepare(deadline).await.unwrap();
    let mut scope = snapshot.auth_scope.clone().unwrap();
    scope.identity.slot = RuntimeSlot::Latest;
    let reply = fixture
        .parent
        .control(
            ControlV1::CompleteCleanup {
                lease: lease.clone(),
                snapshot: snapshot.clone(),
                scope,
            },
            deadline,
        )
        .await;
    assert!(reply.is_err());
    assert_eq!(fixture.record.cleanup_snapshot().unwrap(), snapshot);
    fixture.child.abort(&lease);
    let reply = fixture
        .parent
        .control(
            ControlV1::CompleteCleanup {
                lease,
                snapshot: snapshot.clone(),
                scope: snapshot.auth_scope.clone().unwrap(),
            },
            deadline,
        )
        .await;
    assert!(reply.is_err());
    assert_eq!(fixture.record.cleanup_snapshot().unwrap(), snapshot);
}

#[tokio::test]
async fn remote_cleanup_rebinds_only_after_broker_generation_changes() {
    let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), true);
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    let frozen = fixture.record.cleanup_snapshot().unwrap();
    let mut auth = fixture.auth.load().unwrap().unwrap();
    auth.session_generation = Some(2);
    auth.confirmed_identity.as_mut().unwrap().session_generation = Some(2);
    fixture.auth.save(&auth).unwrap();
    let access = fixture.broker.access_token(None).await.unwrap();
    fixture
        .parent
        .complete_runtime_cleanup(&fixture.broker, &frozen, &access, None)
        .await
        .unwrap();
    let current = fixture.record.cleanup_snapshot().unwrap();
    assert_eq!(
        current.auth_scope.unwrap().identity.session_generation,
        Some(2)
    );
    assert_eq!(
        fixture
            .client
            .access(None)
            .await
            .unwrap()
            .identity()
            .session_generation,
        Some(2)
    );
}

#[tokio::test]
async fn stable_0311_admission_replays_after_redundant_source_cleanup() {
    check_stable_0311_cleanup(
        Platform::Macos,
        RuntimeSlot::Latest,
        None,
        true,
        LegacyDebt::None,
        true,
    )
    .await;
}

#[tokio::test]
async fn stable_0311_admission_replays_after_redundant_source_cleanup_linux() {
    check_stable_0311_cleanup(
        Platform::Linux,
        RuntimeSlot::Latest,
        None,
        true,
        LegacyDebt::None,
        true,
    )
    .await;
}

#[tokio::test]
async fn stable_0311_logout_replays_before_target_binding() {
    check_stable_0311_cleanup(
        Platform::Windows,
        RuntimeSlot::Latest,
        Some(RuntimeSlot::Stable),
        true,
        LegacyDebt::None,
        true,
    )
    .await;
}

#[tokio::test]
async fn stable_0311_logout_replays_before_server_resume() {
    check_stable_0311_cleanup(
        Platform::Linux,
        RuntimeSlot::Latest,
        Some(RuntimeSlot::Latest),
        true,
        LegacyDebt::None,
        true,
    )
    .await;
}

#[tokio::test]
async fn stable_0311_logout_clears_ordinary_latest_source() {
    check_stable_0311_cleanup(
        Platform::Linux,
        RuntimeSlot::Latest,
        Some(RuntimeSlot::Stable),
        false,
        LegacyDebt::None,
        true,
    )
    .await;
}

#[tokio::test]
async fn stable_0311_logout_clears_same_namespace_after_cancel_resume() {
    check_stable_0311_cleanup(
        Platform::Linux,
        RuntimeSlot::Stable,
        Some(RuntimeSlot::Stable),
        false,
        LegacyDebt::None,
        true,
    )
    .await;
}

#[tokio::test]
async fn stable_0311_logout_keeps_fence_with_unrelated_retained_debt() {
    for target_fenced in [true, false] {
        check_stable_0311_cleanup(
            Platform::Linux,
            RuntimeSlot::Latest,
            Some(RuntimeSlot::Stable),
            false,
            LegacyDebt::Retained,
            target_fenced,
        )
        .await;
    }
}

#[tokio::test]
async fn stable_0311_logout_keeps_pending_switch_with_unrelated_selected_debt() {
    check_stable_0311_cleanup(
        Platform::Linux,
        RuntimeSlot::Latest,
        Some(RuntimeSlot::Latest),
        false,
        LegacyDebt::Selected,
        false,
    )
    .await;
}

#[tokio::test]
async fn stable_0311_logout_keeps_pending_switch_with_unbound_selected_split_debt() {
    check_stable_0311_cleanup(
        Platform::Linux,
        RuntimeSlot::Latest,
        Some(RuntimeSlot::Stable),
        false,
        LegacyDebt::SelectedSplit,
        false,
    )
    .await;
}

#[tokio::test]
async fn stable_0311_unscoped_handoff_and_resume_preserve_retained_debt() {
    check_stable_0311_cleanup(
        Platform::Linux,
        RuntimeSlot::Latest,
        None,
        false,
        LegacyDebt::UnscopedRetained,
        true,
    )
    .await;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LegacyDebt {
    None,
    Retained,
    Selected,
    SelectedSplit,
    UnscopedRetained,
}

async fn check_stable_0311_cleanup(
    platform: Platform,
    source_slot: RuntimeSlot,
    logout: Option<RuntimeSlot>,
    with_pair: bool,
    unrelated_debt: LegacyDebt,
    target_fenced: bool,
) {
    use nelomai_client_core::RuntimeWriterQuiescence;

    struct LegacyChild {
        inventory: RuntimeRecordInventory<ProtectedRuntimeStore<Record>>,
        stable: Arc<RuntimeRecordOwner<ProtectedRuntimeStore<Record>>>,
        fail_completion: std::sync::atomic::AtomicBool,
    }
    impl ScopeAdmission for LegacyChild {
        fn check_scope(&self, scope: &RuntimeAuthScope) -> Result<(), PrivateError> {
            self.inventory.check_scope(scope)
        }
        fn bind_empty_scope(
            &self,
            scope: &RuntimeAuthScope,
            writers: &RuntimeWriterQuiescence,
        ) -> Result<(), PrivateError> {
            self.inventory.bind_empty_scope(scope, writers)
        }
        fn cleanup_snapshot_for(
            &self,
            scope: Option<&RuntimeAuthScope>,
        ) -> Result<RuntimeCleanupSnapshotV1, PrivateError> {
            self.inventory.cleanup_snapshot_for(scope)
        }
        fn complete_cleanup(
            &self,
            snapshot: &RuntimeCleanupSnapshotV1,
            scope: &RuntimeAuthScope,
            writers: &RuntimeWriterQuiescence,
        ) -> Result<(), PrivateError> {
            // The exact 0.3.11 parser rejects this field before calling admission.
            assert!(serde_json::to_value(snapshot)
                .unwrap()
                .get("redundant_session_ids")
                .is_none());
            if self.fail_completion.swap(false, Ordering::SeqCst) {
                return Err(PrivateError::RecoveryRequired);
            }
            self.inventory.complete_cleanup(snapshot, scope, writers)
        }
        fn complete_logout(
            &self,
            receipt: &CompletedRuntimeLogoutV1,
            writers: &RuntimeWriterQuiescence,
        ) -> Result<(), PrivateError> {
            use crate::{RuntimeAdmission, RuntimeCacheAdmission};

            // 0.3.11 knows only the supplied selected namespace here. It
            // rejects an identified receipt while the target is unbound
            // and still fenced, unlike current RuntimeCacheAdmission.
            let snapshot = self.stable.cleanup_snapshot().unwrap();
            if receipt.source.identity.as_ref().is_some_and(|identity| {
                identity.slot != snapshot.slot
                    || identity.runtime_version != snapshot.runtime_version
                    || (snapshot.auth_scope.is_none() && snapshot.cleanup_only)
            }) {
                return Err(PrivateError::RecoveryRequired);
            }
            RuntimeCacheAdmission::new(self.stable.clone())
                .complete_logout(receipt, writers)
                .map_err(|_| PrivateError::RecoveryRequired)
        }
    }

    let root = tempfile::tempdir().unwrap();
    let stable_paths = RuntimePaths::new(root.path(), RuntimeSlot::Stable, "0.3.11").unwrap();
    let same_namespace = source_slot == RuntimeSlot::Stable;
    let source_paths = if same_namespace {
        stable_paths.clone()
    } else {
        RuntimePaths::new(root.path(), RuntimeSlot::Latest, "0.4.2").unwrap()
    };
    let target = RuntimeTarget {
        container_version: "0.4.2".into(),
        runtime_version: "0.3.11".into(),
        runtime_contract_version: 1,
        runtime_slot: RuntimeSlot::Stable,
    };
    let auth_store = Arc::new(ProtectedAuthStore::new(Record::default()));
    let mut auth = AuthStoreV1::from_legacy(&StoredAuth::new_install());
    auth.access_token = Some("synthetic-access".into());
    auth.refresh_token = Some("synthetic-refresh".into());
    let source_identity = RuntimeTarget {
        runtime_version: source_paths.runtime_version().into(),
        runtime_slot: source_slot,
        ..target.clone()
    }
    .identity(Some(8))
    .unwrap();
    auth.confirmed_identity = Some(source_identity.clone());
    auth.session_generation = Some(8);
    auth_store.save(&auth).unwrap();
    let unscoped = unrelated_debt == LegacyDebt::UnscopedRetained;
    let (api, bootstrap) = if unscoped {
        auth.confirmed_identity = None;
        auth.session_generation = None;
        auth_store.save(&auth).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let router = axum::Router::new().route(
            "/api/client/v1/bootstrap",
            axum::routing::get(|| async {
                axum::Json(serde_json::json!({
                    "device": {"id":"device", "name":"fixture", "platform":"linux",
                        "runtime_version":null, "runtime_contract_version":null,
                        "runtime_slot":null, "session_generation":null}
                }))
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (api, Some(server))
    } else {
        (ClientApi::new("http://127.0.0.1:9").unwrap(), None)
    };
    let (parent_socket, child_socket) = private_socketpair().unwrap();
    let parent = RemoteOwner::new(
        parent_socket,
        LaunchBinding::fixture(target.clone(), "legacy-stable"),
        RuntimeClientProfile {
            platform,
            platform_version: None,
            architecture: "aarch64".into(),
        },
    )
    .unwrap();
    let broker = Arc::new(AuthBroker::new(api, auth_store.clone(), parent.clone()).unwrap());
    let mut auth = auth_store.load().unwrap().unwrap();
    auth.broker.as_mut().unwrap().confirmed_device_id = Some("device".into());
    auth_store.save(&auth).unwrap();
    let source_backend = Record::default();
    let source = ProtectedRuntimeStore::new(source_backend.clone(), source_paths.clone());
    let mut state = RuntimeStateV1::empty(&source_paths, unscoped);
    state.auth_scope = (!unscoped).then(|| RuntimeAuthScope {
        auth_epoch: 0,
        family: auth.broker.as_ref().unwrap().family.clone(),
        identity: source_identity,
    });
    if with_pair {
        state.desktop_redundancy = Some(
        serde_json::from_value(serde_json::json!({
            "runtime_generation": 1, "connection_generation": 1, "start_operation_id": "start",
            "request_fingerprint": "ab".repeat(32),
            "connection": {"lease_id":"primary", "session_id":"pair", "layer":"stray",
                "tic_connection_mode":"personal", "route_mode":"standalone",
                "status":"connected", "pinned":false, "stopped_at":null},
            "session": {"session_id":"pair", "state":"ready", "role_generation":1,
                "membership_generation":1, "virtual_address_v4":"192.0.2.2", "standby_desired":true}
        }))
        .unwrap(),
        );
    } else {
        state.saved_connection = Some(StoredConnection {
            lease_id: "ordinary-lease".into(),
            pool_id: None,
            layer: nelomai_contracts::Layer::Stray,
            tic_connection_mode: nelomai_contracts::TicConnectionMode::Dynamic,
            route_mode: nelomai_contracts::RouteMode::Standalone,
            egress_mode: nelomai_contracts::EgressMode::Ipv4,
            probe_url: None,
            kind: StoredConnectionKind::DynamicWarm,
            configuration: "synthetic".into(),
            valid_until_unix: Some(1_900_000_000),
        });
    }
    source.save(&state).unwrap();
    let frozen = state.cleanup_snapshot();
    let stable = if same_namespace {
        ProtectedRuntimeStore::new(source_backend.clone(), stable_paths)
    } else {
        let store = ProtectedRuntimeStore::new(Record::default(), stable_paths.clone());
        let mut selected = RuntimeStateV1::empty(&stable_paths, target_fenced);
        if unrelated_debt == LegacyDebt::Selected {
            let mut scope = state.auth_scope.clone().unwrap();
            scope.identity = target.identity(Some(7)).unwrap();
            selected.auth_scope = Some(scope);
            selected.saved_connection = Some(state.saved_connection.clone().unwrap());
        }
        if unrelated_debt == LegacyDebt::SelectedSplit {
            selected.applied_split_tunnel.last_full_sync_unix = Some(1);
        }
        store.save(&selected).unwrap();
        store
    };
    let stable = RuntimeRecordOwner::new(stable);
    let old_paths = RuntimePaths::new(root.path(), RuntimeSlot::Latest, "0.4.1").unwrap();
    let old = ProtectedRuntimeStore::new(Record::default(), old_paths.clone());
    let mut old_state = RuntimeStateV1::empty(&old_paths, false);
    old_state.auth_scope = state.auth_scope.clone().map(|mut scope| {
        scope.identity.slot = old_paths.slot();
        scope.identity.runtime_version = old_paths.runtime_version().into();
        scope
    });
    if unrelated_debt == LegacyDebt::Retained {
        old_state.saved_connection = Some(state.saved_connection.clone().unwrap());
    }
    old.save(&old_state).unwrap();
    let old = RuntimeRecordOwner::new(old);
    let _service = parent.serve(broker.clone()).unwrap();
    let local = CoreLocalStop::new(Arc::new(Tunnel::default()));
    let child = Arc::new(ChildAdmission::new(
        "legacy-stable".into(),
        local.runtime_writer_gates(),
        Arc::new(LegacyChild {
            inventory: RuntimeRecordInventory::new(stable.clone(), Vec::new()),
            stable: stable.clone(),
            fail_completion: (!unscoped).into(),
        }),
    ));
    let client = PrivateRuntimeAuthClient::new(child_socket, child.clone(), local);
    let open_source = || ProtectedRuntimeStore::new(source_backend.clone(), source_paths.clone());
    let legacy = crate::host::LegacyRecords {
        stable: stable.clone(),
        retained: (!same_namespace)
            .then(|| RuntimeRecordOwner::new(open_source()))
            .into_iter()
            .chain([old.clone()])
            .collect(),
    };
    if let Some(bootstrap) = bootstrap {
        let original = broker.transition_source().await.unwrap();
        bootstrap.abort();
        assert!(original.identity().is_none());
        let selected = stable.cleanup_snapshot().unwrap();
        assert!(selected.cleanup_only);
        assert_eq!(
            parent
                .runtime_cleanup_handoff(&original, Some(&legacy))
                .await
                .err(),
            Some(PrivateError::RecoveryRequired)
        );
        assert_eq!(
            open_source().load().unwrap().unwrap().cleanup_snapshot(),
            frozen
        );
        open_source()
            .save(&RuntimeStateV1::empty(&source_paths, false))
            .unwrap();
        let handoff = parent
            .runtime_cleanup_handoff(&original, Some(&legacy))
            .await
            .unwrap();
        assert_eq!(handoff.snapshot(), &selected);
        drop(handoff);

        // An older journal could already contain the unscoped selected
        // snapshot. A resumed generation must still check the omitted debt.
        open_source().save(&state).unwrap();
        auth.confirmed_identity = Some(target.identity(Some(9)).unwrap());
        auth.session_generation = Some(9);
        auth_store.save(&auth).unwrap();
        let access = broker.access_token(None).await.unwrap();
        assert_eq!(
            parent
                .complete_runtime_cleanup(&broker, &selected, &access, Some(&legacy))
                .await,
            Err(PrivateError::RecoveryRequired)
        );
        assert_eq!(stable.cleanup_snapshot().unwrap(), selected);
        assert_eq!(
            open_source().load().unwrap().unwrap().cleanup_snapshot(),
            frozen
        );
        return;
    }
    if !same_namespace {
        let original = broker.transition_source().await.unwrap();
        let handoff = parent
            .runtime_cleanup_handoff(&original, Some(&legacy))
            .await
            .unwrap();
        assert_eq!(handoff.snapshot(), &frozen);
        assert_eq!(
            open_source().load().unwrap().unwrap().cleanup_snapshot(),
            frozen
        );
        drop(handoff);
    }
    if logout != Some(RuntimeSlot::Latest) {
        auth.confirmed_identity = Some(target.identity(Some(9)).unwrap());
        auth.session_generation = Some(9);
        auth_store.save(&auth).unwrap();
    }
    if logout.is_some() {
        let stable_state_before = stable.operational().load().unwrap();
        let stable_before = stable.cleanup_snapshot().unwrap();
        let resumed = broker.transition_source().await.unwrap();
        let receipt = CompletedRuntimeLogoutV1 {
            operation_id: "11111111-1111-4111-8111-111111111111".into(),
            source: RuntimeLogoutSourceV1 {
                auth_epoch: resumed.auth_epoch(),
                family: resumed.family().into(),
                identity: resumed.identity().cloned(),
                device_id: resumed.device_id().into(),
                scope_fingerprint: resumed.scope_fingerprint().into(),
            },
            code: "session_revoked_cleanup_accepted".into(),
            cleanup_reconcile_operation_id: None,
        };
        auth.logout_state = LogoutState::LoggedOut;
        auth.access_token = None;
        auth.refresh_token = None;
        auth.completed_runtime_logout = Some(receipt.clone());
        auth_store.save(&auth).unwrap();
        let deadline = Instant::now() + REQUEST_BUDGET;
        let lease = parent.prepare(deadline).await.unwrap();
        if target_fenced || same_namespace {
            assert!(parent
                .control(
                    ControlV1::CompleteLogout {
                        lease: lease.clone(),
                        receipt: receipt.clone(),
                    },
                    deadline
                )
                .await
                .is_err());
        }
        let mut wrong = receipt.clone();
        wrong.operation_id = "22222222-2222-4222-8222-222222222222".into();
        assert!(parent
            .complete_logout_under_lease(
                &broker,
                lease.clone(),
                &wrong,
                Some(&frozen),
                Some(&legacy),
                deadline
            )
            .await
            .is_err());
        assert_eq!(stable.cleanup_snapshot().unwrap(), stable_before);
        assert_eq!(
            open_source().load().unwrap().unwrap().cleanup_snapshot(),
            frozen
        );
        if unrelated_debt != LegacyDebt::None {
            let pending = [Some(&frozen)]
                .into_iter()
                .chain((unrelated_debt == LegacyDebt::SelectedSplit).then_some(None));
            for interrupted in pending {
                assert_eq!(
                    parent
                        .complete_logout_under_lease(
                            &broker,
                            lease.clone(),
                            &receipt,
                            interrupted,
                            Some(&legacy),
                            deadline,
                        )
                        .await,
                    Err(PrivateError::RecoveryRequired)
                );
            }
            assert_eq!(stable.operational().load().unwrap(), stable_state_before);
            assert_eq!(
                old.cleanup_snapshot().unwrap(),
                old_state.cleanup_snapshot()
            );
            assert_eq!(
                open_source().load().unwrap().unwrap().cleanup_snapshot(),
                frozen
            );
            assert_eq!(
                broker.completed_runtime_logout().await.unwrap(),
                Some(receipt)
            );
            return;
        }

        child.abort(&lease);
        assert!(parent
            .complete_logout_under_lease(
                &broker,
                lease,
                &receipt,
                Some(&frozen),
                Some(&legacy),
                deadline,
            )
            .await
            .is_err());
        assert_eq!(stable.cleanup_snapshot().unwrap(), stable_before);
        assert_eq!(
            open_source().load().unwrap().unwrap().cleanup_snapshot(),
            frozen
        );
        let lease = parent.prepare(deadline).await.unwrap();
        for interrupted in [Some(&frozen), Some(&frozen), None] {
            parent
                .complete_logout_under_lease(
                    &broker,
                    lease.clone(),
                    &receipt,
                    interrupted,
                    Some(&legacy),
                    deadline,
                )
                .await
                .unwrap();
        }
        assert!(open_source().load().unwrap().unwrap().operationally_empty());
        let selected = stable.cleanup_snapshot().unwrap();
        assert!(!selected.cleanup_only);
        assert!(selected.auth_scope.is_none());
        assert_eq!(
            old.cleanup_snapshot().unwrap(),
            old_state.cleanup_snapshot()
        );
        assert_eq!(
            broker.completed_runtime_logout().await.unwrap(),
            Some(receipt)
        );
        return;
    }
    let access = broker.access_token(None).await.unwrap();
    let mut wrong = frozen.clone();
    wrong.redundant_session_ids = vec!["other-pair".into()];
    assert!(parent
        .complete_runtime_cleanup(&broker, &wrong, &access, Some(&legacy))
        .await
        .is_err());
    assert_eq!(
        open_source().load().unwrap().unwrap().cleanup_snapshot(),
        frozen
    );

    assert_eq!(
        parent
            .complete_runtime_cleanup(&broker, &frozen, &access, Some(&legacy))
            .await,
        Err(PrivateError::RecoveryRequired)
    );
    assert_eq!(
        open_source().load().unwrap().unwrap().cleanup_snapshot(),
        frozen
    );
    assert!(stable.cleanup_snapshot().unwrap().cleanup_only);
    parent
        .complete_runtime_cleanup(&broker, &frozen, &access, Some(&legacy))
        .await
        .unwrap();
    assert!(open_source().load().unwrap().unwrap().operationally_empty());
    let cleaned: serde_json::Value =
        serde_json::from_slice(&source_backend.load_record().unwrap().unwrap()).unwrap();
    assert!(cleaned["payload"].get("desktop_redundancy").is_none());
    assert_eq!(
        client
            .access(None)
            .await
            .unwrap()
            .identity()
            .session_generation,
        Some(9)
    );
    // Both completed writes are replayable if the journal commit was interrupted.
    parent
        .complete_runtime_cleanup(&broker, &frozen, &access, Some(&legacy))
        .await
        .unwrap();
}

#[tokio::test]
async fn remote_handoff_closes_admission_until_explicit_recovery() {
    let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), true);
    let mut auth = fixture.auth.load().unwrap().unwrap();
    auth.broker.as_mut().unwrap().confirmed_device_id = Some("device".into());
    fixture.auth.save(&auth).unwrap();
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    let source = fixture.broker.transition_source().await.unwrap();
    let handoff = fixture
        .parent
        .runtime_cleanup_handoff(&source, None)
        .await
        .unwrap();
    assert_eq!(handoff.snapshot().runtime_version, "0.2.16");
    assert!(
        nelomai_client_core::RuntimeStartPreflight::check_start_barrier(fixture.client.as_ref())
            .is_err()
    );
    assert!(fixture.client.access(None).await.is_err());
    drop(handoff);
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    assert!(fixture.client.access(None).await.is_ok());
    assert!(
        nelomai_client_core::RuntimeStartPreflight::check_start_barrier(fixture.client.as_ref())
            .is_ok()
    );
}

#[tokio::test]
async fn child_inventory_cleans_exact_retained_source_without_importing_its_state_into_target() {
    let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), true);
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    let target_scope = fixture
        .record
        .cleanup_snapshot()
        .unwrap()
        .auth_scope
        .unwrap();
    let mut source_scope = target_scope.clone();
    source_scope.identity.runtime_version = "0.2.15".into();
    let paths = RuntimePaths::new(fixture._root.path(), RuntimeSlot::Stable, "0.2.15").unwrap();
    let store = ProtectedRuntimeStore::new(Record::default(), paths);
    let mut old = RuntimeStateV1::import_legacy(
        &StoredAuth::new_install(),
        StoredSplitTunnelState::default(),
        store.paths(),
    );
    old.auth_scope = Some(source_scope.clone());
    store.save(&old).unwrap();
    let source = RuntimeRecordOwner::new(store);
    let inventory = Arc::new(RuntimeRecordInventory::new(
        fixture.record.clone(),
        vec![source.clone()],
    ));
    let child = ChildAdmission::new(
        "retained-source".into(),
        Arc::new(nelomai_client_core::RuntimeWriterGates::default()),
        inventory,
    );
    let lease = child
        .prepare(1, "retained-source", Instant::now() + REQUEST_BUDGET)
        .await
        .unwrap();
    let frozen = child
        .cleanup_snapshot_for(&lease, Some(&source_scope))
        .unwrap();
    assert_eq!(frozen.runtime_version, "0.2.15");
    child
        .complete_cleanup(&lease, &frozen, &target_scope)
        .unwrap();
    assert!(!source.cleanup_snapshot().unwrap().cleanup_only);
    let target = fixture.record.cleanup_snapshot().unwrap();
    assert_eq!(target.auth_scope, Some(target_scope));
    assert_eq!(target.runtime_version, "0.2.16");
    assert!(target.lease_ids.is_empty());
}
#[tokio::test(start_paused = true)]
async fn expired_peer_cannot_issue_queued_refresh() {
    queued_remote_issuance_is_cancelled(false, true).await;
}

struct HeldNative {
    request: Mutex<Option<crate::NativeAuthRequest>>,
    response: tokio::sync::Mutex<
        Option<tokio::sync::oneshot::Receiver<nelomai_client_api::TokenResponse>>,
    >,
}
#[async_trait::async_trait]
impl PrivateBackgroundDispatcher for HeldNative {
    async fn prepare_revocation(&self, _: u64) -> Result<(), crate::BrokerError> {
        Ok(())
    }
    async fn dispatch(
        &self,
        request: crate::NativeAuthRequest,
        _: BackgroundAction,
    ) -> Result<Option<nelomai_client_api::TokenResponse>, crate::NativeAuthFailure> {
        *self.request.lock().unwrap() = Some(request);
        self.response
            .lock()
            .await
            .take()
            .unwrap()
            .await
            .map(Some)
            .map_err(|_| crate::NativeAuthFailure::OutcomeUnknown)
    }
}

async fn delayed_remote_native(case: u8) {
    let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), true);
    let mut auth = fixture.auth.load().unwrap().unwrap();
    auth.broker.as_mut().unwrap().confirmed_device_id = Some("device".into());
    fixture.auth.save(&auth).unwrap();
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let native = Arc::new(HeldNative {
        request: Mutex::new(None),
        response: tokio::sync::Mutex::new(Some(receiver)),
    });
    let (stream, mut peer) = private_socketpair().unwrap();
    let owner = RemoteOwner::new_with_background(
        stream,
        LaunchBinding::fixture(
            RuntimeTarget {
                container_version: "0.2.16".into(),
                runtime_version: "0.2.16".into(),
                runtime_contract_version: 1,
                runtime_slot: RuntimeSlot::Stable,
            },
            "native-budget",
        ),
        RuntimeClientProfile {
            platform: Platform::Macos,
            platform_version: None,
            architecture: "aarch64".into(),
        },
        Some(native.clone()),
    )
    .unwrap();
    let (stamp, _) = fixture.broker.observe_stamped().await.unwrap();
    let deadline = Instant::now() + REQUEST_BUDGET;
    let work = owner.request(
        &fixture.broker,
        500,
        AuthRequestV1::BackgroundCredential {
            stamp: Some(stamp),
            action: BackgroundAction::Recover,
        },
        deadline,
    );
    tokio::pin!(work);
    poll_pending(work.as_mut()).await;
    let prepare = read_frame(&mut peer, deadline).await.unwrap();
    assert!(matches!(
        prepare.message,
        MessageV1::Control(ControlV1::Prepare { .. })
    ));
    tokio::time::advance(Duration::from_secs(4)).await;
    remote::acknowledge_test_control(
        &owner,
        prepare.id,
        ControlAckV1::Prepared {
            lease: PreparedLease {
                incarnation: "native-budget".into(),
                request: prepare.id,
                cancel_generation: 0,
            },
        },
    );
    poll_pending(work.as_mut()).await;
    let validate = read_frame(&mut peer, deadline).await.unwrap();
    assert!(matches!(
        validate.message,
        MessageV1::Control(ControlV1::ValidateScope { .. })
    ));
    tokio::time::advance(Duration::from_secs(2)).await;
    remote::acknowledge_test_control(&owner, validate.id, ControlAckV1::Done);
    poll_pending(work.as_mut()).await;
    let request = native
        .request
        .lock()
        .unwrap()
        .take()
        .expect("native operation dispatched");
    let before = fixture.auth.load().unwrap();
    if case == 0 {
        let wire: serde_json::Value =
            serde_json::from_str(&request.operation_json().unwrap()).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let remaining = wire["expires_at_unix_ms"]
            .as_u64()
            .unwrap()
            .saturating_sub(now);
        assert!(
            (3_900..=4_000).contains(&remaining),
            "six seconds in controls must leave only four native seconds; got {remaining}ms"
        );
        return;
    }
    tokio::time::advance(Duration::from_secs(4)).await;
    if case == 2 {
        sender.send(recovered_response()).unwrap();
    }
    let result = tokio::time::timeout(Duration::from_millis(1), work.as_mut()).await;
    assert!(
        matches!(result, Ok(Err(PrivateError::Timeout))),
        "native wait and ready late callback must expire at the original deadline: {result:?}"
    );
    assert_eq!(
        fixture.auth.load().unwrap(),
        before,
        "late callback must not mutate protected auth"
    );
}

#[tokio::test(start_paused = true)]
async fn remote_native_preparation_spends_original_budget() {
    delayed_remote_native(0).await;
}
#[tokio::test(start_paused = true)]
async fn remote_native_wait_expires_at_original_deadline() {
    delayed_remote_native(1).await;
}
#[tokio::test(start_paused = true)]
async fn remote_native_ready_late_callback_cannot_mutate_auth() {
    delayed_remote_native(2).await;
}

#[tokio::test(start_paused = true)]
async fn frame_read_and_incoming_queue_do_not_regenerate_request_budget() {
    let (mut sender, receiver) = tokio::io::duplex(4096);
    let (outbox, mut incoming) = transport::connect(receiver);
    let started = Instant::now();
    let bytes =
        serde_json::to_vec(&FrameV1::new(1, MessageV1::Request(AuthRequestV1::State))).unwrap();
    let header = (bytes.len() as u32).to_be_bytes();
    sender.write_all(&header[..1]).await.unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(6)).await;
    sender.write_all(&header[1..]).await.unwrap();
    sender.write_all(&bytes).await.unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(3)).await;
    let (_, deadline) = incoming.recv().await.unwrap();
    assert_eq!(deadline, started + REQUEST_BUDGET);
    assert_eq!(deadline - Instant::now(), Duration::from_secs(1));
    outbox.close();
}

#[tokio::test(start_paused = true)]
async fn nlm071_partial_frame_keeps_original_ten_second_fail_closed_bound() {
    let (mut peer, stream) = tokio::io::duplex(4096);
    let (outbox, _incoming) = transport::connect(stream);
    let started = Instant::now();
    peer.write_all(&[0]).await.unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(9)).await;
    assert!(!outbox.is_closed());
    peer.write_all(&[0]).await.unwrap(); // More header bytes do not restart time.
    tokio::time::advance(Duration::from_secs(1)).await;
    transport::closed(&mut outbox.cancellation()).await;
    assert_eq!(started.elapsed(), Duration::from_secs(10));
}

#[tokio::test]
async fn outbox_rejects_oversize_before_queueing_owned_credentials() {
    let (stream, _peer) = tokio::io::duplex(8);
    let (outbox, _) = transport::connect(stream);
    let frame = FrameV1::new(
        1,
        MessageV1::Request(AuthRequestV1::Login {
            stamp: None,
            request: RuntimeLogin {
                login: "synthetic".into(),
                password: "x".repeat(MAX_FRAME_BYTES + 1),
                device_name: "fixture".into(),
            },
            supports_login_rejection: false,
        }),
    );
    assert_eq!(
        outbox.enqueue(frame, Instant::now() + REQUEST_BUDGET),
        Err(PrivateError::Protocol)
    );
}

#[tokio::test]
async fn dropping_client_logout_waiter_does_not_abort_already_started_owner_revocation() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let incoming = entered.clone();
    let released = release.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let router = axum::Router::new().route("/api/client/v1/auth/logout-runtime", axum::routing::post(move || {
        let incoming = incoming.clone(); let released = released.clone();
        async move { incoming.notify_one(); released.notified().await; axum::Json(serde_json::json!({"api_version":"1","request_id":"synthetic","code":"session_revoked_cleanup_accepted"})) }
    }));
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let fixture = Fixture::new(api, true);
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    fixture.client.state().await.unwrap();
    let client = fixture.client.clone();
    let logout = tokio::spawn(async move { client.logout().await });
    tokio::time::timeout(Duration::from_secs(1), entered.notified())
        .await
        .unwrap();
    logout.abort();
    assert!(logout.await.unwrap_err().is_cancelled());
    assert_eq!(
        fixture.auth.load().unwrap().unwrap().logout_state,
        LogoutState::Pending
    );
    release.notify_one();
    tokio::time::timeout(Duration::from_secs(1), async {
        while fixture.auth.load().unwrap().unwrap().logout_state != LogoutState::LoggedOut {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("owner must complete HTTP revocation after waiter drop");
    assert!(fixture
        .auth
        .load()
        .unwrap()
        .unwrap()
        .refresh_token
        .is_none());
    server.abort();
}

struct HeldRuntimeCommand {
    expected: crate::host::HostRequestV1,
    entered: tokio::sync::Notify,
    stop_checks_complete: tokio::sync::Notify,
    stage: AtomicUsize,
}

#[async_trait::async_trait]
impl crate::host::PrivateOwnerCommands for HeldRuntimeCommand {
    async fn dispatch(
        &self,
        _: &RuntimeTarget,
        request: crate::host::HostRequestV1,
        _: Instant,
    ) -> Result<crate::host::HostResponseV1, PrivateError> {
        assert_eq!(
            serde_json::to_value(request).unwrap(),
            serde_json::to_value(&self.expected).unwrap(),
        );
        self.stage.store(1, Ordering::SeqCst);
        self.entered.notify_one();
        self.stop_checks_complete.notified().await;
        self.stage.store(2, Ordering::SeqCst);
        Ok(crate::host::HostResponseV1::Done)
    }
}

#[tokio::test]
async fn accepted_runtime_restart_survives_peer_eof_until_owner_release() {
    assert_runtime_command_survives_peer_eof(
        Platform::Android,
        crate::host::HostRequestV1::RuntimeRestart,
    )
    .await;
}

#[tokio::test]
async fn windows_and_linux_runtime_switch_commands_survive_peer_eof() {
    use crate::host::HostRequestV1;
    for platform in [Platform::Windows, Platform::Linux] {
        for request in [
            HostRequestV1::RuntimeSelect {
                slot: RuntimeSlot::Stable,
            },
            HostRequestV1::RuntimeCancel,
            HostRequestV1::RuntimeReady,
        ] {
            assert_runtime_command_survives_peer_eof(platform, request).await;
        }
    }
}

async fn assert_runtime_command_survives_peer_eof(
    platform: Platform,
    request: crate::host::HostRequestV1,
) {
    let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), true);
    let commands = Arc::new(HeldRuntimeCommand {
        expected: request.clone(),
        entered: tokio::sync::Notify::new(),
        stop_checks_complete: tokio::sync::Notify::new(),
        stage: AtomicUsize::new(0),
    });
    let (owner_socket, mut runtime_socket) = private_socketpair().unwrap();
    let owner = RemoteOwner::new_with_owner(
        owner_socket,
        LaunchBinding::fixture(
            RuntimeTarget {
                container_version: "0.2.16".into(),
                runtime_version: "0.2.16".into(),
                runtime_contract_version: 1,
                runtime_slot: RuntimeSlot::Stable,
            },
            "restart-eof",
        ),
        RuntimeClientProfile {
            platform,
            platform_version: None,
            architecture: "aarch64".into(),
        },
        None,
        Some(commands.clone()),
    )
    .unwrap();
    let _service = owner.serve(fixture.broker.clone()).unwrap();
    write_frame(
        &mut runtime_socket,
        FrameV1::new(42, MessageV1::Request(AuthRequestV1::Owner { request })),
        Instant::now() + REQUEST_BUDGET,
    )
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(1), commands.entered.notified())
        .await
        .expect("command must enter common owner dispatch");
    drop(runtime_socket);
    tokio::time::timeout(Duration::from_secs(1), async {
        while owner.is_connected() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("runtime EOF must reach owner pump");
    assert_eq!(commands.stage.load(Ordering::SeqCst), 1);
    commands.stop_checks_complete.notify_one();
    tokio::time::timeout(Duration::from_millis(100), async {
        while commands.stage.load(Ordering::SeqCst) != 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("accepted command must release owner after stop checks despite peer EOF");
}

#[derive(Clone, Default)]
struct Record(Arc<Mutex<Option<Vec<u8>>>>);

#[tokio::test]
async fn legacy_logout_recovers_empty_orphan_scope_but_preserves_operational_state() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let router = axum::Router::new().route("/api/client/v1/auth/logout-runtime", axum::routing::post(|| async {
        axum::Json(serde_json::json!({"api_version":"1","request_id":"synthetic","code":"session_revoked_cleanup_accepted", "cleanup_reconcile_operation_id":"22222222-2222-4222-8222-222222222222"}))
    }));
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let fixture = Fixture::new(api, true);
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    // Reproduce the pre-provider Android lost update: owner auth is legacy,
    // while the runtime has already durably bound a different scoped family.
    let mut auth = fixture.auth.load().unwrap().unwrap();
    auth.confirmed_identity = None;
    auth.session_generation = None;
    let meta = auth.broker.as_mut().unwrap();
    meta.family = "33333333-3333-4333-8333-333333333333".into();
    meta.confirmed_device_id = Some("11111111-1111-4111-8111-111111111111".into());
    fixture.auth.save(&auth).unwrap();
    fixture.broker.logout().await.unwrap();
    let receipt = fixture
        .broker
        .completed_runtime_logout()
        .await
        .unwrap()
        .unwrap();
    assert!(receipt.source.identity.is_none());
    let operational = fixture.record.operational();
    let empty = operational.load().unwrap().unwrap();
    assert_ne!(
        empty.auth_scope.as_ref().unwrap().family,
        receipt.source.family
    );
    let deadline = Instant::now() + REQUEST_BUDGET;
    let lease = fixture.parent.prepare(deadline).await.unwrap();
    fixture
        .broker
        .stop_runtime_logout_cleanup(&receipt, None)
        .await
        .unwrap();
    let mut nonempty = empty.clone();
    nonempty.compatibility = Some(StoredCompatibility {
        update_required: false,
        observed_at_unix: 1,
    });
    let mut pending = empty.clone();
    pending.pending_compensation_stop = Some(StoredPendingCompensationStop {
        restore_killswitch_off: false,
        background_cleanup: false,
        start_operation_id: None,
        inferred_release: false,
        operation_id: "synthetic-stop".into(),
        lease_id: "synthetic-lease".into(),
        accept_warm: false,
        failure_code: None,
        recovery_contract_version: None,
        redundant_session_id: None,
    });
    let mut split = empty.clone();
    split.applied_split_tunnel.last_full_sync_unix = Some(1);
    for state in [nonempty, pending, split] {
        operational.save(&state).unwrap();
        fixture
            .record
            .split()
            .save(&state.applied_split_tunnel)
            .unwrap();
        assert!(!operational.load().unwrap().unwrap().operationally_empty());
        let before = fixture.runtime_backend.load_record().unwrap();
        assert!(matches!(
            fixture
                .parent
                .control(
                    ControlV1::CompleteLogout {
                        lease: lease.clone(),
                        receipt: receipt.clone()
                    },
                    deadline
                )
                .await,
            Err(_) | Ok(ControlAckV1::Error { .. })
        ));
        assert_eq!(fixture.runtime_backend.load_record().unwrap(), before);
    }
    operational.save(&empty).unwrap();
    fixture
        .record
        .split()
        .save(&empty.applied_split_tunnel)
        .unwrap();
    assert!(matches!(
        fixture
            .parent
            .control(
                ControlV1::CompleteLogout {
                    lease: lease.clone(),
                    receipt
                },
                deadline
            )
            .await
            .unwrap(),
        ControlAckV1::Done
    ));
    let cleared = operational.load().unwrap().unwrap();
    assert!(cleared.auth_scope.is_none());
    assert!(cleared.operationally_empty());
    fixture.child.abort(&lease);
    fixture
        .broker
        .finish_runtime_logout_cleanup(
            &fixture
                .broker
                .completed_runtime_logout()
                .await
                .unwrap()
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(matches!(
        fixture.client.access(None).await,
        Err(nelomai_client_core::CoreError::SignedOut)
    ));
    server.abort();
}

#[tokio::test]
async fn completed_logout_clears_only_receipt_source_under_live_child_lease() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let router = axum::Router::new().route("/api/client/v1/auth/logout-runtime", axum::routing::post(|| async {
        axum::Json(serde_json::json!({"api_version":"1","request_id":"synthetic","code":"session_revoked_cleanup_accepted", "cleanup_reconcile_operation_id":"22222222-2222-4222-8222-222222222222"}))
    }));
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let fixture = Fixture::new(api, true);
    let mut auth = fixture.auth.load().unwrap().unwrap();
    auth.broker.as_mut().unwrap().confirmed_device_id =
        Some("11111111-1111-4111-8111-111111111111".into());
    fixture.auth.save(&auth).unwrap();
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    fixture.client.access(None).await.unwrap();
    fixture.broker.logout().await.unwrap();
    let receipt = fixture
        .broker
        .completed_runtime_logout()
        .await
        .unwrap()
        .unwrap();
    assert!(fixture
        .record
        .cleanup_snapshot()
        .unwrap()
        .auth_scope
        .is_some());
    let deadline = Instant::now() + REQUEST_BUDGET;
    let lease = fixture.parent.prepare(deadline).await.unwrap();
    let mut foreign = receipt.clone();
    foreign.source.identity.as_mut().unwrap().runtime_version = "0.2.17".into();
    let before = fixture.record.cleanup_snapshot().unwrap();
    assert!(matches!(
        fixture
            .parent
            .control(
                ControlV1::CompleteLogout {
                    lease: lease.clone(),
                    receipt: foreign
                },
                deadline
            )
            .await,
        Err(_) | Ok(ControlAckV1::Error { .. })
    ));
    assert_eq!(fixture.record.cleanup_snapshot().unwrap(), before);
    assert!(matches!(
        fixture
            .parent
            .control(
                ControlV1::CompleteLogout {
                    lease: lease.clone(),
                    receipt
                },
                deadline
            )
            .await
            .unwrap(),
        ControlAckV1::Done
    ));
    assert!(fixture
        .record
        .cleanup_snapshot()
        .unwrap()
        .auth_scope
        .is_none());
    assert!(fixture.client.check_start_barrier().is_err());
    fixture.child.abort(&lease);
    server.abort();
}
impl ProtectedRecordStore for Record {
    fn load_record(&self) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(self.0.lock().unwrap().clone())
    }
    fn save_record(&self, bytes: &[u8]) -> Result<(), StorageError> {
        *self.0.lock().unwrap() = Some(bytes.into());
        Ok(())
    }
    fn delete_record(&self) -> Result<(), StorageError> {
        *self.0.lock().unwrap() = None;
        Ok(())
    }
}
#[derive(Default)]
struct Tunnel(
    AtomicUsize,
    AtomicUsize,
    AtomicBool,
    AtomicBool,
    AtomicBool,
    AtomicBool,
    tokio::sync::Notify,
);
#[async_trait::async_trait]
impl TunnelController for Tunnel {
    async fn start(&self, _: TunnelStartRequest) -> Result<(), TunnelError> {
        self.1.fetch_add(1, Ordering::SeqCst);
        if self.2.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_secs(31)).await;
            return Err(TunnelError::Backend("tunnel_start_timeout".into()));
        }
        Ok(())
    }
    async fn stop(&self) -> Result<(), TunnelError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        if self.5.load(Ordering::SeqCst) {
            self.6.notified().await;
        }
        if self.2.load(Ordering::SeqCst) {
            return Err(TunnelError::Backend("redundant_stop_pending".into()));
        }
        Ok(())
    }
    async fn status(&self) -> Result<TunnelStatus, TunnelError> {
        Ok(if self.2.load(Ordering::SeqCst) {
            TunnelStatus::Failed
        } else {
            TunnelStatus::Stopped
        })
    }
    async fn owns_redundant_session(&self) -> Result<bool, TunnelError> {
        Ok(self.3.load(Ordering::SeqCst))
    }
    async fn stop_on_owner_eof(&self) -> Result<(), TunnelError> {
        if self.4.load(Ordering::SeqCst) {
            Ok(())
        } else {
            self.stop().await
        }
    }
}

struct Fixture {
    _root: tempfile::TempDir,
    _service: OwnerService,
    parent: Arc<RemoteOwner>,
    broker: Arc<AuthBroker>,
    client: Arc<PrivateRuntimeAuthClient>,
    child: Arc<ChildAdmission>,
    auth: Arc<ProtectedAuthStore<Record>>,
    tunnel: Arc<Tunnel>,
    local: Arc<CoreLocalStop<Tunnel>>,
    record: Arc<RuntimeRecordOwner<ProtectedRuntimeStore<Record>>>,
    auth_backend: Record,
    runtime_backend: Record,
}

#[tokio::test]
async fn channel_diagnostics_distinguish_eof_cancel_and_timeout() {
    for expected in ["peer_eof", "request_cancelled", "request_timeout"] {
        let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), false);
        let (mut peer, socket) = private_socketpair().unwrap();
        let client =
            PrivateRuntimeAuthClient::new(socket, fixture.child.clone(), fixture.local.clone());
        if expected == "peer_eof" {
            drop(peer);
        } else {
            let deadline = Instant::now() + Duration::from_millis(100);
            let request = client.request(AuthRequestV1::State, deadline);
            tokio::pin!(request);
            poll_pending(request.as_mut()).await;
            read_frame(&mut peer, deadline).await.unwrap();
            if expected == "request_timeout" {
                assert!(matches!(request.await, Err(PrivateError::Timeout)));
            }
            // Dropping a dispatched, unanswered request must still fail closed.
        }
        let reason = tokio::time::timeout(Duration::from_secs(1), client.wait_for_channel_close())
            .await
            .unwrap();
        assert_eq!(reason, expected);
        assert!(client.is_channel_closed());
        assert!(client.check_start_barrier().is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn android_queued_reply_respects_the_original_drain_window() {
    use crate::host::{HostRequestV1, HostResponseV1, UpdateRequestV2};
    use std::{
        future::Future,
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};

    // The transport asks for the next byte only after queuing a decoded frame.
    // Advance the clock there, before the dispatcher runs on this same thread.
    struct AfterFrame<R> {
        reader: R,
        pause: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    }
    impl<R: AsyncRead + Unpin> AsyncRead for AfterFrame<R> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if let Some(pause) = &mut self.pause {
                std::task::ready!(pause.as_mut().poll(cx));
                self.pause = None;
            }
            Pin::new(&mut self.reader).poll_read(cx, buf)
        }
    }

    let status = || HostRequestV1::UpdateV2 {
        request: UpdateRequestV2::Status {},
    };
    // Send at 9s. The frame expires at 10s and the drain ends at 14s.
    for (label, request, pause_ms, must_close) in [
        ("queued", status(), 2000, false),
        ("provision", status(), 2000, false),
        ("error", status(), 4999, false),
        ("limit", status(), 5000, true),
        ("unknown", status(), 2000, true),
        ("mutation", HostRequestV1::RuntimeReady, 2000, true),
        ("control", status(), 2000, true),
    ] {
        let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), true);
        let (mut owner, socket) = tokio::io::duplex(8192);
        let (reader, writer) = tokio::io::split(socket);
        let (mut first, input) = tokio::io::duplex(8192);
        let paused = input.chain(AfterFrame {
            reader,
            pause: Some(Box::pin(tokio::time::advance(Duration::from_millis(
                pause_ms,
            )))),
        });
        let client = PrivateRuntimeAuthClient::new(
            tokio::io::join(paused, writer),
            fixture.child.clone(),
            fixture.local.clone(),
        );
        let access = fixture.broker.access_token(None).await.unwrap();
        let stamp = ScopeStamp::from_access(&access);
        let request = if label == "provision" {
            AuthRequestV1::BackgroundCredential {
                stamp: Some(stamp.clone()),
                action: BackgroundAction::Provision,
            }
        } else {
            AuthRequestV1::Owner { request }
        };
        let deadline = Instant::now() + REQUEST_BUDGET;
        let read = client.request(request, deadline);
        tokio::pin!(read);
        poll_pending(read.as_mut()).await;
        let id = read_frame(&mut owner, deadline).await.unwrap().id;
        let reply = |id| {
            FrameV1::new(
                id,
                MessageV1::Response(AuthResponseV1::Owner {
                    response: HostResponseV1::Done,
                }),
            )
        };
        tokio::time::advance(Duration::from_secs(9)).await;
        let late = match label {
            "unknown" => reply(id + 1),
            "provision" => FrameV1::new(
                id,
                MessageV1::Response(AuthResponseV1::Access { stamp, access }),
            ),
            "error" => FrameV1::new(
                id,
                MessageV1::Response(AuthResponseV1::Error {
                    error: PrivateError::Service,
                }),
            ),
            "control" => FrameV1::new(id, MessageV1::Control(ControlV1::Revoke)),
            _ => reply(id),
        };
        write_frame(&mut first, late, deadline).await.unwrap();
        drop(first);
        if must_close {
            // Leave the caller unpolled so its own timeout cannot hide a
            // missed rejection in the dispatcher.
            let reason = timeout_at(
                deadline + Duration::from_secs(5),
                client.wait_for_channel_close(),
            )
            .await
            .expect(label);
            assert_eq!(reason, "response_or_control_rejected", "{label}");
            continue;
        }
        assert!(matches!(read.await, Err(PrivateError::Timeout)), "{label}");
        assert!(!client.is_channel_closed());

        let next = client.owner_request(status());
        tokio::pin!(next);
        poll_pending(next.as_mut()).await;
        let deadline = Instant::now() + REQUEST_BUDGET;
        let next_id = read_frame(&mut owner, deadline).await.unwrap().id;
        assert_ne!(id, next_id);
        write_frame(&mut owner, reply(next_id), deadline)
            .await
            .unwrap();
        assert!(matches!(next.await, Ok(HostResponseV1::Done)));
    }
}

#[tokio::test(start_paused = true)]
async fn android_tile_timeout_drains_parallel_reads_without_accepting_late_results() {
    use crate::host::{HostRequestV1, UpdateRequestV2};
    let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), true);
    let token = fixture.broker.access_token(None).await.unwrap();
    let stamp = ScopeStamp::from_access(&token);
    let scope = transport::scope(&token);
    let child = Arc::new(ChildAdmission::new(
        "tile".into(),
        fixture.local.runtime_writer_gates(),
        fixture.record.clone(),
    ));
    let lease = child
        .prepare(1, "tile", Instant::now() + REQUEST_BUDGET)
        .await
        .unwrap();
    child.commit(&lease, &scope).unwrap();
    child.grant(&lease, &scope).unwrap();
    let (mut owner, socket) = tokio::io::duplex(8192);
    let client = PrivateRuntimeAuthClient::new(socket, child, fixture.local.clone());
    let deadline = Instant::now() + REQUEST_BUDGET;
    let provision = client.request(
        AuthRequestV1::BackgroundCredential {
            stamp: Some(stamp.clone()),
            action: BackgroundAction::Provision,
        },
        deadline,
    );
    let access = client.request(
        AuthRequestV1::AccessToken {
            stamp: Some(stamp.clone()),
            stale: None,
        },
        deadline,
    );
    let update = client.owner_request(HostRequestV1::UpdateV2 {
        request: UpdateRequestV2::Status {},
    });
    let check = client.owner_request(HostRequestV1::UpdateV2 {
        request: UpdateRequestV2::Check {
            reason: crate::host::UpdateCheckReason::Startup,
        },
    });
    let state = client.request(AuthRequestV1::State, deadline);
    let status = client.owner_request(HostRequestV1::RuntimeStatus);
    let background = client.request(
        AuthRequestV1::BackgroundCredential {
            stamp: Some(stamp.clone()),
            action: BackgroundAction::Status,
        },
        deadline,
    );
    tokio::pin!(provision, access, update, check, state, status, background);
    poll_pending(state.as_mut()).await;
    poll_pending(status.as_mut()).await;
    poll_pending(background.as_mut()).await;
    poll_pending(provision.as_mut()).await;
    poll_pending(access.as_mut()).await;
    poll_pending(update.as_mut()).await;
    poll_pending(check.as_mut()).await;
    let mut ids = Vec::new();
    for _ in 0..3 {
        ids.push(read_frame(&mut owner, deadline).await.unwrap().id);
    }
    let p = read_frame(&mut owner, deadline).await.unwrap();
    let a = read_frame(&mut owner, deadline).await.unwrap();
    let u = read_frame(&mut owner, deadline).await.unwrap();
    let c = read_frame(&mut owner, deadline).await.unwrap();
    assert!(matches!(
        a.message,
        MessageV1::Request(AuthRequestV1::AccessToken { .. })
    ));
    assert!(a.remaining_ms <= 10_000 && u.remaining_ms <= 10_000);
    tokio::time::advance(Duration::from_secs(12)).await;
    poll_pending(access.as_mut()).await;
    poll_pending(update.as_mut()).await;
    poll_pending(check.as_mut()).await;
    poll_pending(state.as_mut()).await;
    poll_pending(status.as_mut()).await;
    poll_pending(background.as_mut()).await;
    for id in ids {
        write_frame(
            &mut owner,
            FrameV1::new(
                id,
                MessageV1::Response(AuthResponseV1::Error {
                    error: PrivateError::Timeout,
                }),
            ),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    }
    for (id, reply) in [
        (
            c.id,
            AuthResponseV1::Error {
                error: PrivateError::Timeout,
            },
        ),
        (
            u.id,
            AuthResponseV1::Owner {
                response: crate::host::HostResponseV1::Done,
            },
        ),
        (
            p.id,
            AuthResponseV1::Access {
                stamp: stamp.clone(),
                access: token.clone(),
            },
        ),
        (
            a.id,
            AuthResponseV1::Access {
                stamp,
                access: token,
            },
        ),
    ] {
        write_frame(
            &mut owner,
            FrameV1::new(id, MessageV1::Response(reply)),
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();
    }
    assert!(matches!(access.await, Err(PrivateError::Timeout)));
    assert!(matches!(update.await, Err(PrivateError::Timeout)));
    assert!(matches!(check.await, Err(PrivateError::Timeout)));
    assert!(matches!(provision.await, Err(PrivateError::Timeout)));
    assert!(matches!(state.await, Err(PrivateError::Timeout)));
    assert!(matches!(status.await, Err(PrivateError::Timeout)));
    assert!(matches!(background.await, Err(PrivateError::Timeout)));
    assert!(!client.is_channel_closed());
}

#[tokio::test]
async fn android_tile_timeout_before_first_byte_preserves_provision_budget() {
    let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), false);
    let (mut wire, socket) = tokio::io::duplex(8192);
    let client =
        PrivateRuntimeAuthClient::new(socket, fixture.child.clone(), fixture.local.clone());
    let deadline = Instant::now() + REQUEST_BUDGET;
    let request = client.request(
        AuthRequestV1::BackgroundCredential {
            stamp: None,
            action: BackgroundAction::Provision,
        },
        deadline,
    );
    tokio::pin!(request);
    poll_pending(request.as_mut()).await;
    // Buffer the exact bytes while the owner has not started reading.
    let len = wire.read_u32().await.unwrap();
    let mut bytes = vec![0; len as usize];
    wire.read_exact(&mut bytes).await.unwrap();
    // Initialize the shared test clock on a live runtime before freezing it.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(12)).await;
    let (mut relay, socket) = tokio::io::duplex(8192);
    relay.write_u32(len).await.unwrap();
    relay.write_all(&bytes).await.unwrap();
    let (_owner, mut incoming) = transport::connect(socket);
    let (frame, received_deadline) = incoming.recv().await.unwrap();
    assert!(matches!(
        frame.message,
        MessageV1::Request(AuthRequestV1::BackgroundCredential {
            action: BackgroundAction::Provision,
            ..
        })
    ));
    assert!(received_deadline <= deadline);
    assert!(received_deadline + AUTH_REPLY_MARGIN * 2 > Instant::now());
}

#[tokio::test]
async fn android_tile_timeout_after_the_first_byte_retires_only_the_expired_request() {
    use std::{
        future::Future,
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::ReadBuf;
    struct Pause<R>(R, usize);
    impl<R: AsyncRead + Unpin> AsyncRead for Pause<R> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            self.1 += 1;
            if self.1 == 2 {
                let mut pause = std::pin::pin!(tokio::time::advance(Duration::from_secs(12)));
                let _ = pause.as_mut().poll(cx);
            }
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }
    let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), false);
    let (mut peer, stream) = tokio::io::duplex(8192);
    let (read, write) = tokio::io::split(stream);
    // Buffer the whole frame. Common is paused while decoding, not while
    // waiting for an incomplete frame to arrive.
    let deadline = Instant::now() + REQUEST_BUDGET;
    let mut frame = FrameV1::new(1, MessageV1::Request(AuthRequestV1::State));
    frame.deadline_ns = Some(transport::wire_deadline(deadline).unwrap());
    write_frame(&mut peer, frame, deadline).await.unwrap();
    tokio::time::pause();
    let owner = RemoteOwner::new(
        tokio::io::join(Pause(read, 0), write),
        LaunchBinding::fixture(
            RuntimeTarget {
                container_version: "0.5.3".into(),
                runtime_version: "0.5.3".into(),
                runtime_contract_version: 1,
                runtime_slot: RuntimeSlot::Latest,
            },
            "mid-read",
        ),
        RuntimeClientProfile {
            platform: Platform::Android,
            platform_version: None,
            architecture: "aarch64".into(),
        },
    )
    .unwrap();
    let _service = owner.serve(fixture.broker.clone()).unwrap();
    let reply = read_frame(&mut peer, deadline + REQUEST_BUDGET)
        .await
        .unwrap();
    assert_eq!(reply.id, 1);
    assert!(matches!(
        reply.message,
        MessageV1::Response(AuthResponseV1::Error {
            error: PrivateError::Timeout
        })
    ));
    let next = Instant::now() + REQUEST_BUDGET;
    write_frame(
        &mut peer,
        FrameV1::new(2, MessageV1::Request(AuthRequestV1::State)),
        next,
    )
    .await
    .unwrap();
    let reply = read_frame(&mut peer, next).await.unwrap();
    assert_eq!(reply.id, 2);
    assert!(matches!(
        reply.message,
        MessageV1::Response(AuthResponseV1::State {
            state: RuntimeAuthState::LoggedOut,
            ..
        })
    ));
    assert!(owner.is_connected());
}

#[tokio::test]
async fn android_tile_timeout_queued_state_and_late_scope_ack_preserve_channel() {
    let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), true);
    let (stream, mut peer) = private_socketpair().unwrap();
    let owner = RemoteOwner::new(
        stream,
        LaunchBinding::fixture(
            RuntimeTarget {
                container_version: "0.2.16".into(),
                runtime_version: "0.2.16".into(),
                runtime_contract_version: 1,
                runtime_slot: RuntimeSlot::Latest,
            },
            "queued-peer",
        ),
        RuntimeClientProfile {
            platform: Platform::Android,
            platform_version: None,
            architecture: "aarch64".into(),
        },
    )
    .unwrap();
    let (_, observation) = fixture.broker.observe_stamped().await.unwrap();
    let scope = transport::scope(&observation.access.unwrap());
    let deadline = Instant::now() + REQUEST_BUDGET;
    write_frame(
        &mut peer,
        FrameV1::new(1, MessageV1::Request(AuthRequestV1::State)),
        deadline,
    )
    .await
    .unwrap();
    // Suspend after decoding, before the service starts consuming frames.
    tokio::time::timeout_at(deadline, async {
        while remote::queued_frames(&owner) < 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(5)).await;
    tokio::time::resume();
    // The ACK's own frame budget can expire before the owner's control.
    let until = Instant::now() + REQUEST_BUDGET;
    let pending = owner.control(
        ControlV1::CheckScope {
            scope: scope.clone(),
        },
        until,
    );
    tokio::pin!(pending);
    poll_pending(pending.as_mut()).await;
    let check = read_frame(&mut peer, until).await.unwrap();
    write_frame(
        &mut peer,
        FrameV1::new(check.id, MessageV1::Ack(ControlAckV1::Done)),
        Instant::now() + Duration::from_secs(5),
    )
    .await
    .unwrap();
    tokio::time::timeout_at(until, async {
        while remote::queued_frames(&owner) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(7)).await;
    tokio::time::resume();
    let _service = owner.serve(fixture.broker.clone()).unwrap();
    assert!(matches!(pending.await, Err(PrivateError::Timeout)));
    assert!(Instant::now() < until);
    let reply = read_frame(&mut peer, Instant::now() + REQUEST_BUDGET)
        .await
        .unwrap();
    assert_eq!(reply.id, 1);
    assert!(matches!(
        reply.message,
        MessageV1::Response(AuthResponseV1::Error {
            error: PrivateError::Timeout
        })
    ));

    for delay in [0, 12, 0, 14] {
        let deadline = Instant::now() + REQUEST_BUDGET;
        let check = owner.control(
            ControlV1::CheckScope {
                scope: scope.clone(),
            },
            deadline,
        );
        tokio::pin!(check);
        poll_pending(check.as_mut()).await;
        let frame = read_frame(&mut peer, deadline).await.unwrap();
        assert!(matches!(
            frame.message,
            MessageV1::Control(ControlV1::CheckScope { .. })
        ));
        if delay != 0 {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(delay)).await;
            tokio::time::resume();
        }
        if delay == 14 {
            remote::acknowledge_test_control(&owner, frame.id, ControlAckV1::Done);
            assert!(matches!(check.await, Err(PrivateError::Timeout)));
            assert!(!owner.is_connected());
            break;
        }
        write_frame(
            &mut peer,
            FrameV1::new(frame.id, MessageV1::Ack(ControlAckV1::Done)),
            Instant::now() + REQUEST_BUDGET,
        )
        .await
        .unwrap();
        if delay != 0 {
            assert!(matches!(check.await, Err(PrivateError::Timeout)));
        } else {
            assert!(matches!(check.await, Ok(ControlAckV1::Done)));
        }
        assert!(owner.is_connected());
    }
}

#[tokio::test(start_paused = true)]
async fn android_tile_timeout_during_scope_check_returns_only_a_bounded_refusal() {
    use nelomai_client_core::RuntimeWriterQuiescence;
    use std::{
        future::Future,
        sync::atomic::AtomicU64,
        task::{Context, Waker},
    };

    struct SlowRecord(AtomicU64);
    impl ScopeAdmission for SlowRecord {
        fn bind_empty_scope(
            &self,
            _: &RuntimeAuthScope,
            _: &RuntimeWriterQuiescence,
        ) -> Result<(), PrivateError> {
            Ok(())
        }

        fn check_scope(&self, _: &RuntimeAuthScope) -> Result<(), PrivateError> {
            // The synchronous Android read can be in Binder when the owner
            // is suspended. Move only the test clock while the check is active.
            let delay = Duration::from_secs(self.0.swap(0, Ordering::SeqCst));
            if !delay.is_zero() {
                let started = Instant::now();
                let mut advance = std::pin::pin!(tokio::time::advance(delay));
                let _ = advance
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()));
                assert_eq!(started.elapsed(), delay);
            }
            Ok(())
        }
    }

    let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), true);
    let access = fixture.broker.access_token(None).await.unwrap();
    let scope = transport::scope(&access);
    let record = Arc::new(SlowRecord(AtomicU64::new(0)));
    let child = Arc::new(ChildAdmission::new(
        "tile".into(),
        fixture.local.runtime_writer_gates(),
        record.clone(),
    ));
    let lease = child
        .prepare(1, "tile", Instant::now() + REQUEST_BUDGET)
        .await
        .unwrap();
    child.commit(&lease, &scope).unwrap();
    child.grant(&lease, &scope).unwrap();
    let (mut owner, socket) = tokio::io::duplex(8192);
    let client = PrivateRuntimeAuthClient::new(socket, child, fixture.local.clone());
    for (id, delay) in [(1, 12), (3, 0), (4, 14)] {
        record.0.store(delay, Ordering::SeqCst);
        // A second CheckScope can be decoded behind the blocked read.
        for request_id in id..=if delay == 12 { id + 1 } else { id } {
            write_frame(
                &mut owner,
                FrameV1::new(
                    request_id,
                    MessageV1::Control(ControlV1::CheckScope {
                        scope: scope.clone(),
                    }),
                ),
                Instant::now() + REQUEST_BUDGET,
            )
            .await
            .unwrap();
        }
        if delay == 14 {
            assert_eq!(client.wait_for_channel_close().await, "enqueue_timeout");
            break;
        }
        for request_id in id..=if delay == 12 { id + 1 } else { id } {
            let reply = read_frame(&mut owner, Instant::now() + Duration::from_secs(15))
                .await
                .unwrap();
            assert_eq!(reply.id, request_id);
            if delay == 12 {
                assert!(matches!(
                    reply.message,
                    MessageV1::Ack(ControlAckV1::Error {
                        error: PrivateError::Timeout
                    })
                ));
                assert!(reply.remaining_ms <= 2_000);
            } else {
                assert!(matches!(reply.message, MessageV1::Ack(ControlAckV1::Done)));
            }
        }
        assert!(!client.is_channel_closed());
    }
}

fn android_latest_read_fixture() -> Fixture {
    let api = ClientApi::new("http://127.0.0.1:9").unwrap();
    let initial = Fixture::new(api.clone(), true);
    Fixture::from_records_with_commands(
        tempfile::tempdir().unwrap(),
        api,
        initial.auth_backend.clone(),
        initial.runtime_backend.clone(),
        None,
        None,
        Some(Arc::new(LogoutReady::default())),
    )
}

#[tokio::test(start_paused = true)]
async fn android_tile_timeout_refuses_unsent_reads_and_keeps_the_next_state_live() {
    let fixture = android_latest_read_fixture();
    let access = fixture.broker.access_token(None).await.unwrap();
    let stamp = ScopeStamp::from_access(&access);
    let (stream, mut peer) = tokio::io::duplex(8192);
    let owner = RemoteOwner::new(
        stream,
        LaunchBinding::fixture(
            RuntimeTarget::from_identity(&stamp.runtime_scope().unwrap().identity),
            "queued-read",
        ),
        RuntimeClientProfile {
            platform: Platform::Android,
            platform_version: None,
            architecture: "aarch64".into(),
        },
    )
    .unwrap();
    // Suspend Common after the scope checks, before the writer's first poll.
    for (id, request) in [
        (1, AuthRequestV1::State),
        (
            2,
            AuthRequestV1::BackgroundCredential {
                stamp: Some(stamp.clone()),
                action: BackgroundAction::Status,
            },
        ),
        (
            3,
            AuthRequestV1::AccessToken {
                stamp: Some(stamp),
                stale: None,
            },
        ),
        (4, AuthRequestV1::State),
        (5, AuthRequestV1::State),
    ] {
        let until = Instant::now() + REQUEST_BUDGET;
        let reply = owner.request(&fixture.broker, id, request, until);
        tokio::pin!(reply);
        for _ in 0..if id == 3 { 2 } else { 1 } {
            poll_pending(reply.as_mut()).await;
            let check = read_frame(&mut peer, until).await.unwrap();
            assert!(matches!(
                check.message,
                MessageV1::Control(ControlV1::CheckScope { .. })
            ));
            remote::acknowledge_test_control(&owner, check.id, ControlAckV1::Done);
        }
        reply.await.unwrap();
        tokio::time::advance(Duration::from_secs(match id {
            4 => 0,
            5 => 14,
            _ => 12,
        }))
        .await;
        let result = read_frame(&mut peer, Instant::now() + REQUEST_BUDGET).await;
        if id == 5 {
            assert!(result.is_err());
            assert!(!owner.is_connected());
            break;
        }
        let frame = result.unwrap_or_else(|_| panic!("missing reply {id}"));
        assert_eq!(frame.id, id);
        if id == 4 {
            assert!(matches!(
                frame.message,
                MessageV1::Response(AuthResponseV1::State {
                    state: RuntimeAuthState::Active,
                    ..
                })
            ));
        } else {
            assert!(matches!(
                frame.message,
                MessageV1::Response(AuthResponseV1::Error {
                    error: PrivateError::Timeout
                })
            ));
        }
        assert!(owner.is_connected());
    }
}

#[tokio::test(start_paused = true)]
async fn android_tile_timeout_does_not_issue_an_expired_queued_scope_check() {
    let fixture = android_latest_read_fixture();
    let scope = transport::scope(&fixture.broker.access_token(None).await.unwrap());
    let (stream, mut peer) = tokio::io::duplex(8192);
    let owner = RemoteOwner::new(
        stream,
        LaunchBinding::fixture(
            RuntimeTarget::from_identity(&scope.identity),
            "queued-check",
        ),
        RuntimeClientProfile {
            platform: Platform::Android,
            platform_version: None,
            architecture: "aarch64".into(),
        },
    )
    .unwrap();
    // The wire budget has whole milliseconds. Less than one cannot
    // authorize a write, even if the local clock is just short of expiry.
    for delay_us in [9_999_500, 12_000_000, 0, 14_000_000] {
        let until = Instant::now() + REQUEST_BUDGET;
        let check = owner.control(
            ControlV1::CheckScope {
                scope: scope.clone(),
            },
            until,
        );
        tokio::pin!(check);
        poll_pending(check.as_mut()).await;
        tokio::time::advance(Duration::from_micros(delay_us)).await;
        if delay_us == 0 {
            let frame = read_frame(&mut peer, until).await.unwrap();
            assert_eq!(frame.id, 3);
            remote::acknowledge_test_control(&owner, frame.id, ControlAckV1::Done);
            assert!(matches!(check.await, Ok(ControlAckV1::Done)));
        } else {
            let failure = check.await;
            if delay_us < 14_000_000 {
                assert!(matches!(failure, Err(PrivateError::Timeout)));
            } else {
                assert!(failure.is_err());
            }
        }
        assert_eq!(owner.is_connected(), delay_us < 14_000_000);
    }
}

#[tokio::test(start_paused = true)]
async fn suspension_after_the_complete_frame_does_not_turn_it_into_a_failed_write() {
    use std::{
        future::Future,
        pin::Pin,
        task::{Context, Poll},
    };
    #[derive(Default)]
    struct PauseAfterBody(Vec<u8>);
    impl AsyncWrite for PauseAfterBody {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.0.extend_from_slice(buf);
            if self.0.len() > 4 {
                // Both header and body are already accepted by the socket.
                let mut pause = std::pin::pin!(tokio::time::advance(Duration::from_secs(12)));
                let _ = pause.as_mut().poll(cx);
            }
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            self.poll_flush(cx)
        }
    }

    let mut socket = PauseAfterBody::default();
    let deadline = Instant::now() + REQUEST_BUDGET;
    let sent = write_frame(
        &mut socket,
        FrameV1::new(1, MessageV1::Response(AuthResponseV1::Done)),
        deadline,
    )
    .await;
    assert!(Instant::now() > deadline);
    let frame = read_frame(&mut socket.0.as_slice(), Instant::now() + REQUEST_BUDGET)
        .await
        .unwrap();
    assert_eq!(frame.id, 1);
    assert_eq!(sent, Ok(()));
}

#[tokio::test(start_paused = true)]
async fn expired_partial_frame_cannot_finish_on_a_ready_socket() {
    // Leave space for the header only. Poll the writer manually so that
    // it first sees the newly available space after the deadline.
    let (mut stream, mut peer) = tokio::io::duplex(1024);
    stream.write_all(&[0; 1020]).await.unwrap();
    let write = write_frame(
        &mut stream,
        FrameV1::new(1, MessageV1::Response(AuthResponseV1::Done)),
        Instant::now() + REQUEST_BUDGET,
    );
    tokio::pin!(write);
    poll_pending(write.as_mut()).await;
    peer.read_exact(&mut [0; 1020]).await.unwrap();
    assert!(peer.read_u32().await.unwrap() > 0);
    tokio::time::advance(Duration::from_secs(12)).await;
    assert_eq!(write.await, Err(PrivateError::Timeout));
}

#[tokio::test(start_paused = true)]
async fn android_tile_timeout_only_replaces_a_frame_before_any_header_byte_is_written() {
    for sent in [0, 1] {
        let (mut stream, mut peer) = tokio::io::duplex(16);
        let filler = vec![0x55; 16 - sent];
        stream.write_all(&filler).await.unwrap();
        let (outbox, _incoming) = transport::connect(stream);
        let deadline = Instant::now() + REQUEST_BUDGET;
        outbox
            .enqueue_until(
                FrameV1::new(1, MessageV1::Response(AuthResponseV1::Done)),
                deadline,
                deadline + AUTH_REPLY_MARGIN * 2,
                None,
            )
            .unwrap();
        // Let the writer block in the header, then resume after expiry.
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(12)).await;
        let mut prefix = vec![0; filler.len()];
        peer.read_exact(&mut prefix).await.unwrap();
        assert_eq!(prefix, filler);
        let frame = read_frame(&mut peer, Instant::now() + REQUEST_BUDGET).await;
        if sent == 0 {
            let frame = frame.unwrap();
            assert_eq!(frame.id, 1);
            assert!(matches!(
                frame.message,
                MessageV1::Response(AuthResponseV1::Error {
                    error: PrivateError::Timeout
                })
            ));
            assert!(!outbox.is_closed());
        } else {
            assert!(frame.is_err());
            assert!(outbox.is_closed());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn android_tile_timeout_preserves_a_queued_push_reply_before_the_first_write() {
    use crate::host::{HostRequestV1, HostResponseV1};
    struct CompletedCleanup;
    #[async_trait::async_trait]
    impl crate::host::PrivateOwnerCommands for CompletedCleanup {
        async fn dispatch(
            &self,
            _: &RuntimeTarget,
            request: HostRequestV1,
            _: Instant,
        ) -> Result<HostResponseV1, PrivateError> {
            assert!(matches!(request, HostRequestV1::PushCleanup));
            Ok(HostResponseV1::Done)
        }
    }

    let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), true);
    let (stream, mut peer) = tokio::io::duplex(8192);
    let owner = RemoteOwner::new_with_owner(
        stream,
        LaunchBinding::fixture(
            RuntimeTarget {
                container_version: "0.5.3".into(),
                runtime_version: "0.5.3".into(),
                runtime_contract_version: 1,
                runtime_slot: RuntimeSlot::Latest,
            },
            "queued-push",
        ),
        RuntimeClientProfile {
            platform: Platform::Android,
            platform_version: None,
            architecture: "aarch64".into(),
        },
        None,
        Some(Arc::new(CompletedCleanup)),
    )
    .unwrap();
    // Synchronous dispatch queues the response before the writer gets a poll.
    for (id, pause) in [(1, 12), (2, 0), (3, 14)] {
        owner
            .request(
                &fixture.broker,
                id,
                AuthRequestV1::Owner {
                    request: HostRequestV1::PushCleanup,
                },
                Instant::now() + REQUEST_BUDGET,
            )
            .await
            .unwrap();
        tokio::time::advance(Duration::from_secs(pause)).await;
        let reply = read_frame(&mut peer, Instant::now() + REQUEST_BUDGET).await;
        if pause == 14 {
            assert!(reply.is_err());
            assert!(!owner.is_connected());
        } else {
            let frame = reply.unwrap();
            assert_eq!(frame.id, id);
            if pause == 12 {
                assert!(frame.remaining_ms <= 2_000);
                assert!(matches!(
                    frame.message,
                    MessageV1::Response(AuthResponseV1::Error {
                        error: PrivateError::Timeout
                    })
                ));
            }
            assert!(owner.is_connected());
        }
    }
}

#[tokio::test]
async fn android_tile_timeout_owner_replies_after_suspension_and_next_access_works() {
    use crate::host::{HostRequestV1, HostResponseV1, UpdateRequestV2};
    #[derive(Default)]
    struct DelayedStatus(tokio::sync::Notify);
    #[async_trait::async_trait]
    impl crate::host::PrivateOwnerCommands for DelayedStatus {
        async fn dispatch(
            &self,
            _: &RuntimeTarget,
            request: HostRequestV1,
            _: Instant,
        ) -> Result<HostResponseV1, PrivateError> {
            assert!(matches!(
                request,
                HostRequestV1::UpdateV2 {
                    request: UpdateRequestV2::Status {}
                } | HostRequestV1::PushCleanup
            ));
            self.0.notify_one();
            std::future::pending().await
        }
    }

    let api = ClientApi::new("http://127.0.0.1:9").unwrap();
    let initial = Fixture::new(api.clone(), true);
    let status = Arc::new(DelayedStatus::default());
    let fixture = Fixture::from_records_with_commands(
        tempfile::tempdir().unwrap(),
        api,
        initial.auth_backend.clone(),
        initial.runtime_backend.clone(),
        None,
        None,
        Some(status.clone()),
    );
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    let original = fixture.client.access(None).await.unwrap();
    for request in [
        HostRequestV1::UpdateV2 {
            request: UpdateRequestV2::Status {},
        },
        HostRequestV1::PushCleanup,
    ] {
        let read = fixture.client.owner_request(request);
        tokio::pin!(read);
        poll_pending(read.as_mut()).await;
        status.0.notified().await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(12)).await;
        tokio::time::resume();
        assert!(matches!(read.await, Err(PrivateError::Timeout)));
        assert_eq!(
            fixture.client.access(None).await.unwrap().access_token(),
            original.access_token()
        );
    }
}

#[tokio::test(start_paused = true)]
async fn android_tile_timeout_missing_response_and_logout_still_fail_closed() {
    let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), true);
    let access = fixture.broker.access_token(None).await.unwrap();
    for kind in ["access", "logout", "refresh"] {
        let (mut owner, socket) = tokio::io::duplex(8192);
        let client =
            PrivateRuntimeAuthClient::new(socket, fixture.child.clone(), fixture.local.clone());
        let deadline = Instant::now() + REQUEST_BUDGET;
        let request = client.request(
            match kind {
                "logout" => AuthRequestV1::Logout {
                    stamp: None,
                    cancel_login_request: None,
                },
                _ => AuthRequestV1::AccessToken {
                    stamp: Some(ScopeStamp::from_access(&access)),
                    stale: (kind == "refresh").then(|| access.clone()),
                },
            },
            deadline,
        );
        tokio::pin!(request);
        poll_pending(request.as_mut()).await;
        read_frame(&mut owner, deadline).await.unwrap();
        tokio::time::advance(REQUEST_BUDGET + Duration::from_millis(1)).await;
        if kind == "access" {
            poll_pending(request.as_mut()).await;
            tokio::time::advance(AUTH_REPLY_MARGIN * 2).await;
        }
        assert!(matches!(request.await, Err(PrivateError::Timeout)));
        assert!(client.is_channel_closed());
    }
}

#[tokio::test(start_paused = true)]
async fn background_provision_drains_a_delayed_reply_without_extending_mutation_authority() {
    for reply in [Some(2), Some(4), None] {
        let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), false);
        let (mut owner, socket) = tokio::io::duplex(8192);
        let client =
            PrivateRuntimeAuthClient::new(socket, fixture.child.clone(), fixture.local.clone());
        let deadline = Instant::now() + REQUEST_BUDGET;
        let request = client.request(
            AuthRequestV1::BackgroundCredential {
                stamp: None,
                action: BackgroundAction::Provision,
            },
            deadline,
        );
        tokio::pin!(request);
        poll_pending(request.as_mut()).await;
        let frame = read_frame(&mut owner, deadline).await.unwrap();
        assert!(frame.remaining_ms <= 10_000);
        tokio::time::advance(REQUEST_BUDGET + Duration::from_secs(2)).await;
        if let Some(delay) = reply {
            poll_pending(request.as_mut()).await;
            tokio::time::advance(Duration::from_secs(delay - 2)).await;
            write_frame(
                &mut owner,
                FrameV1::new(
                    frame.id,
                    MessageV1::Response(AuthResponseV1::Error {
                        error: PrivateError::RecoveryRequired,
                    }),
                ),
                Instant::now() + Duration::from_secs(1),
            )
            .await
            .unwrap();
            if delay == 4 {
                // Let the reader deliver the response before the timeout is polled.
                for _ in 0..32 {
                    if client.response_delivered(frame.id) {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
                assert!(client.response_delivered(frame.id));
                assert!(matches!(request.await, Err(PrivateError::Timeout)));
                assert!(client.is_channel_closed());
                continue;
            }
            assert!(matches!(request.await, Err(PrivateError::RecoveryRequired)));
            assert!(!client.is_channel_closed());
            let next = client.request(AuthRequestV1::State, Instant::now() + REQUEST_BUDGET);
            tokio::pin!(next);
            poll_pending(next.as_mut()).await;
            let frame = read_frame(&mut owner, Instant::now() + REQUEST_BUDGET)
                .await
                .unwrap();
            write_frame(
                &mut owner,
                FrameV1::new(
                    frame.id,
                    MessageV1::Response(AuthResponseV1::Error {
                        error: PrivateError::Cancelled,
                    }),
                ),
                Instant::now() + Duration::from_secs(1),
            )
            .await
            .unwrap();
            assert!(matches!(next.await, Err(PrivateError::Cancelled)));
        } else {
            assert!(matches!(request.await, Err(PrivateError::Timeout)));
            assert!(Instant::now() <= deadline + Duration::from_secs(4));
            assert!(client.is_channel_closed());
        }
    }
}

#[tokio::test]
async fn completed_private_requests_do_not_accumulate_or_expire_idle_channel() {
    let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), true);
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    for _ in 0..(MAX_PENDING * 4) {
        assert_eq!(
            fixture.client.state().await.unwrap(),
            RuntimeAuthState::Active
        );
        fixture.client.access(None).await.unwrap();
    }
    tokio::time::pause();
    tokio::time::advance(REQUEST_BUDGET * 4).await;
    tokio::time::resume();
    assert_eq!(
        fixture.client.state().await.unwrap(),
        RuntimeAuthState::Active
    );
    assert!(fixture.parent.is_connected());
}

#[tokio::test(start_paused = true)]
async fn delayed_android_transition_stop_returns_a_negative_ack_before_wire_expiry() {
    let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), false);
    fixture.tunnel.5.store(true, Ordering::SeqCst);
    let (mut owner, socket) = tokio::io::duplex(8192);
    let client =
        PrivateRuntimeAuthClient::new(socket, fixture.child.clone(), fixture.local.clone());
    let started = Instant::now();
    let deadline = started + REQUEST_BUDGET;
    write_frame(
        &mut owner,
        FrameV1::new(1, MessageV1::Control(ControlV1::StopForTransition)),
        deadline,
    )
    .await
    .unwrap();
    let ack = read_frame(&mut owner, deadline).await.unwrap();
    assert_eq!(ack.id, 1);
    assert!(matches!(
        ack.message,
        MessageV1::Ack(ControlAckV1::Error {
            error: PrivateError::RecoveryRequired
        })
    ));
    assert_eq!(fixture.tunnel.0.load(Ordering::SeqCst), 1);
    assert!(started.elapsed() >= REQUEST_BUDGET - AUTH_REPLY_MARGIN);
    assert!(started.elapsed() < REQUEST_BUDGET);
    fixture.tunnel.6.notify_one();
    tokio::time::advance(AUTH_REPLY_MARGIN).await;
    assert!(!client.is_channel_closed());
    assert!(client.check_start_barrier().is_err());
}

#[tokio::test]
async fn saturated_owner_keeps_processing_acks_until_a_slot_is_released() {
    let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), true);
    let (stream, mut peer) = private_socketpair().unwrap();
    let owner = RemoteOwner::new(
        stream,
        LaunchBinding::fixture(
            RuntimeTarget {
                container_version: "0.2.16".into(),
                runtime_version: "0.2.16".into(),
                runtime_contract_version: 1,
                runtime_slot: RuntimeSlot::Stable,
            },
            "saturated-owner",
        ),
        RuntimeClientProfile {
            platform: Platform::Macos,
            platform_version: None,
            architecture: "aarch64".into(),
        },
    )
    .unwrap();
    let _service = owner.serve(fixture.broker.clone()).unwrap();
    let deadline = Instant::now() + REQUEST_BUDGET;
    let state_request = |id| FrameV1::new(id, MessageV1::Request(AuthRequestV1::State));
    let ack = |id| FrameV1::new(id, MessageV1::Ack(ControlAckV1::Done));
    let mut checks = vec![];
    for id in 1..=MAX_PENDING as u64 {
        write_frame(&mut peer, state_request(id), deadline)
            .await
            .unwrap();
        let check = read_frame(&mut peer, deadline).await.unwrap();
        assert!(matches!(
            check.message,
            MessageV1::Control(ControlV1::CheckScope { .. })
        ));
        checks.push(check.id);
    }
    // Hold all owner tasks open. Queue the next request ahead of the ACKs
    // so the read pump must drain them without admitting a ninth operation.
    write_frame(&mut peer, state_request(MAX_PENDING as u64 + 1), deadline)
        .await
        .unwrap();
    for id in checks {
        write_frame(&mut peer, ack(id), deadline).await.unwrap();
    }
    let mut replies = Vec::new();
    for _ in 0..MAX_PENDING + 2 {
        let frame = read_frame(&mut peer, deadline).await.unwrap();
        match frame.message {
            MessageV1::Control(ControlV1::CheckScope { .. }) => {
                write_frame(&mut peer, ack(frame.id), deadline)
                    .await
                    .unwrap();
            }
            MessageV1::Response(AuthResponseV1::State {
                state: RuntimeAuthState::Active,
                ..
            }) => {
                replies.push(frame.id);
            }
            _ => panic!("unexpected reply on saturated channel"),
        }
    }
    replies.sort_unstable();
    assert_eq!(replies, (1..=MAX_PENDING as u64 + 1).collect::<Vec<_>>());
    assert!(owner.is_connected());
}

#[tokio::test(start_paused = true)]
async fn saturated_client_waits_before_dispatch_without_closing_the_channel() {
    let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), false);
    let (mut peer, socket) = tokio::io::duplex(8192);
    let client =
        PrivateRuntimeAuthClient::new(socket, fixture.child.clone(), fixture.local.clone());
    let deadline = Instant::now() + REQUEST_BUDGET;
    let mut requests = Vec::new();
    for _ in 0..MAX_PENDING {
        let mut request = Box::pin(client.request(AuthRequestV1::State, deadline));
        poll_pending(request.as_mut()).await;
        let id = read_frame(&mut peer, deadline).await.unwrap().id;
        requests.push((id, request));
    }
    let mut abandoned = Box::pin(client.request(AuthRequestV1::State, deadline));
    poll_pending(abandoned.as_mut()).await;
    drop(abandoned);
    assert!(!client.is_channel_closed());
    let short = Instant::now() + Duration::from_millis(100);
    assert!(matches!(
        client.request(AuthRequestV1::State, short).await,
        Err(PrivateError::Timeout)
    ));
    assert!(!client.is_channel_closed());
    // Resume a waiter with its timer expired and a slot ready.
    let mut late = Box::pin(client.request(
        AuthRequestV1::State,
        Instant::now() + Duration::from_millis(100),
    ));
    poll_pending(late.as_mut()).await;
    let mut queued = Box::pin(client.request(AuthRequestV1::State, deadline));
    poll_pending(queued.as_mut()).await;
    tokio::time::advance(Duration::from_millis(50)).await;
    let (id, first) = requests.remove(0);
    write_frame(
        &mut peer,
        FrameV1::new(id, MessageV1::Response(AuthResponseV1::Done)),
        deadline,
    )
    .await
    .unwrap();
    assert!(matches!(first.await, Ok(AuthResponseV1::Done)));
    assert!(matches!(late.await, Err(PrivateError::Timeout)));
    assert!(!client.is_channel_closed());
    poll_pending(queued.as_mut()).await;
    let next = read_frame(&mut peer, deadline).await.unwrap();
    assert_eq!(next.id, (MAX_PENDING + 1) as u64);
    requests.push((next.id, queued));
    for (id, request) in requests {
        write_frame(
            &mut peer,
            FrameV1::new(id, MessageV1::Response(AuthResponseV1::Done)),
            deadline,
        )
        .await
        .unwrap();
        assert!(matches!(request.await, Ok(AuthResponseV1::Done)));
    }
    assert!(!client.is_channel_closed());
}

#[tokio::test]
async fn native_start_timeout_and_cleanup_pending_keep_real_auth_channel_usable() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let router = axum::Router::new().route("/api/client/v1/connections/start", axum::routing::post(|| async {
        axum::Json(serde_json::json!({
            "api_version":"1", "request_id":"synthetic", "reused":false,
            "configuration":"[Interface]\nPrivateKey = synthetic\n",
            "connection":{"lease_id":"11111111-1111-4111-8111-111111111111",
                "layer":"stray", "transport_protocol":"wireguard", "tic_connection_mode":"dynamic",
                "route_mode":"standalone", "egress_mode":"ipv4", "status":"issued", "pinned":false}
        }))
    }));
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    for native_owner in [false, true] {
        let fixture = Fixture::new(api.clone(), true);
        fixture
            .parent
            .admit_empty_current(&fixture.broker)
            .await
            .unwrap();
        fixture.tunnel.2.store(true, Ordering::SeqCst);
        fixture.tunnel.3.store(native_owner, Ordering::SeqCst);
        let core = Arc::new(nelomai_client_core::ClientCore::new(
            Arc::new(api.clone()),
            Arc::new(fixture.record.operational()),
            fixture.client.clone(),
            fixture.local.clone(),
            Arc::new(nelomai_client_core::NoopLogger),
        ));
        let before = fixture.auth.load().unwrap();
        let starting = core.clone();
        let start =
            tokio::spawn(async move { starting.start(nlm071_options(), 1_700_000_000).await });
        tokio::time::timeout(Duration::from_secs(1), async {
            while fixture.tunnel.1.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        for _ in 0..MAX_PENDING * 2 {
            let observation = core.begin_foreground_observation().await;
            core.foreground_state(observation, None).await;
        }
        // Native waits longer than the private request budget. No pending auth
        // request is dropped or timed out just because native Start times out.
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(31)).await;
        tokio::time::resume();
        let result = start.await.unwrap();
        assert!(
            matches!(result, Err(nelomai_client_core::CoreError::Tunnel(ref code)) if code == "tunnel_start_timeout"),
            "{result:?}"
        );
        assert_eq!(fixture.tunnel.1.load(Ordering::SeqCst), 1);
        assert!(!core.runtime_channel_closed());
        assert_eq!(
            fixture.client.state().await.unwrap(),
            RuntimeAuthState::Active
        );
        assert_eq!(fixture.auth.load().unwrap(), before);
    }
    server.abort();
}
impl Fixture {
    fn new(api: ClientApi, active: bool) -> Self {
        Self::with_background(api, active, None)
    }
    fn with_background(
        api: ClientApi,
        active: bool,
        background: Option<Arc<dyn PrivateBackgroundDispatcher>>,
    ) -> Self {
        Self::with_pause(api, active, background, None)
    }
    fn with_pause(
        api: ClientApi,
        active: bool,
        background: Option<Arc<dyn PrivateBackgroundDispatcher>>,
        pause: Option<Arc<AdmissionPause>>,
    ) -> Self {
        let root = tempfile::tempdir().unwrap();
        let auth_backend = Record::default();
        let auth = Arc::new(ProtectedAuthStore::new(auth_backend.clone()));
        let legacy = StoredAuth::new_install();
        let target = RuntimeTarget {
            container_version: "0.2.16".into(),
            runtime_version: "0.2.16".into(),
            runtime_contract_version: 1,
            runtime_slot: RuntimeSlot::Stable,
        };
        let mut initial_auth = AuthStoreV1::from_legacy(&legacy);
        if active {
            initial_auth.access_token = Some("synthetic-access".into());
            initial_auth.refresh_token = Some("synthetic-refresh".into());
            initial_auth.confirmed_identity = Some(target.identity(Some(1)).unwrap());
            initial_auth.session_generation = Some(1);
        }
        auth.save(&initial_auth).unwrap();
        let paths = RuntimePaths::new(root.path(), RuntimeSlot::Stable, "0.2.16").unwrap();
        let runtime_backend = Record::default();
        let store = ProtectedRuntimeStore::new(runtime_backend.clone(), paths);
        let mut initial = RuntimeStateV1::import_legacy(
            &legacy,
            StoredSplitTunnelState::default(),
            store.paths(),
        );
        initial.cleanup_only = false;
        store.save(&initial).unwrap();
        Self::from_records(root, api, auth_backend, runtime_backend, background, pause)
    }

    fn from_records(
        root: tempfile::TempDir,
        api: ClientApi,
        auth_backend: Record,
        runtime_backend: Record,
        background: Option<Arc<dyn PrivateBackgroundDispatcher>>,
        pause: Option<Arc<AdmissionPause>>,
    ) -> Self {
        Self::from_records_with_commands(
            root,
            api,
            auth_backend,
            runtime_backend,
            background,
            pause,
            None,
        )
    }

    fn from_records_with_commands(
        root: tempfile::TempDir,
        api: ClientApi,
        auth_backend: Record,
        runtime_backend: Record,
        background: Option<Arc<dyn PrivateBackgroundDispatcher>>,
        pause: Option<Arc<AdmissionPause>>,
        android_commands: Option<Arc<dyn crate::host::PrivateOwnerCommands>>,
    ) -> Self {
        let (platform, slot) = if android_commands.is_some() {
            (Platform::Android, RuntimeSlot::Latest)
        } else {
            (Platform::Macos, RuntimeSlot::Stable)
        };
        let target = RuntimeTarget {
            container_version: "0.2.16".into(),
            runtime_version: "0.2.16".into(),
            runtime_contract_version: 1,
            runtime_slot: slot,
        };
        let auth = Arc::new(ProtectedAuthStore::new(auth_backend.clone()));
        let paths = RuntimePaths::new(root.path(), slot, "0.2.16").unwrap();
        if slot == RuntimeSlot::Latest {
            let mut saved = auth.load().unwrap().unwrap();
            if let Some(identity) = &mut saved.confirmed_identity {
                if identity.slot != slot {
                    identity.slot = slot;
                    auth.save(&saved).unwrap();
                    let stable =
                        RuntimePaths::new(root.path(), RuntimeSlot::Stable, "0.2.16").unwrap();
                    let mut operational =
                        ProtectedRuntimeStore::new(runtime_backend.clone(), stable)
                            .load()
                            .unwrap()
                            .unwrap();
                    operational.slot = slot;
                    ProtectedRuntimeStore::new(runtime_backend.clone(), paths.clone())
                        .save(&operational)
                        .unwrap();
                }
            }
        }
        let store = ProtectedRuntimeStore::new(runtime_backend.clone(), paths);
        let record = RuntimeRecordOwner::new(store);
        let tunnel = Arc::new(Tunnel::default());
        let stop = CoreLocalStop::new(tunnel.clone());
        let child = Arc::new(ChildAdmission::new(
            "fixture-child".into(),
            stop.runtime_writer_gates(),
            Arc::new(RuntimeRecordInventory::new(record.clone(), vec![])),
        ));
        let (parent_socket, child_socket) = match pause {
            Some(pause) => pause.sockets(),
            None => private_socketpair().unwrap(),
        };
        let parent = RemoteOwner::new_with_owner(
            parent_socket,
            LaunchBinding::fixture(target, "fixture-child"),
            RuntimeClientProfile {
                platform,
                platform_version: None,
                architecture: "aarch64".into(),
            },
            background,
            android_commands,
        )
        .unwrap();
        let broker = Arc::new(AuthBroker::new(api, auth.clone(), parent.clone()).unwrap());
        let service = parent.serve(broker.clone()).unwrap();
        let client = Arc::new(PrivateRuntimeAuthClient::new(
            child_socket,
            child.clone(),
            stop.clone(),
        ));
        Self {
            _root: root,
            _service: service,
            parent,
            broker,
            client,
            child,
            auth,
            tunnel,
            local: stop,
            record,
            auth_backend,
            runtime_backend,
        }
    }
}

#[tokio::test]
async fn fresh_install_reports_logged_out() {
    let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), false);

    assert_eq!(
        fixture.client.state().await.unwrap(),
        RuntimeAuthState::LoggedOut
    );
}

// This uses the same CoreLocalStop state/epoch as the private reader, rather
// than inferring presentation from a stop counter or a standalone stop port.
#[tokio::test]
async fn nlm071_peer_eof_stops_real_core_without_claiming_logout_or_ready() {
    use nelomai_client_core::{ClientCore, NoopLogger, Phase};
    let api = ClientApi::new("http://127.0.0.1:9").unwrap();
    let fixture = Fixture::new(api.clone(), true);
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    fixture.client.access(None).await.unwrap();
    assert!(!fixture.client.is_channel_closed());
    let core = ClientCore::new(
        Arc::new(api),
        Arc::new(fixture.record.operational()),
        fixture.client.clone(),
        fixture.local.clone(),
        Arc::new(NoopLogger),
    );
    fixture.local.stop_local_for_transition().await.unwrap();
    assert_eq!(core.state().await.phase, Phase::Ready);
    let auth_before = fixture.auth.load().unwrap();
    let runtime_before = fixture.record.operational().load().unwrap();
    let stops_before = fixture.tunnel.0.load(Ordering::SeqCst);
    fixture.parent.revoke_peer(); // Real socket shutdown/EOF, no Revoke or Stop control.
    tokio::time::timeout(Duration::from_secs(1), async {
        while fixture.tunnel.0.load(Ordering::SeqCst) == stops_before {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("EOF must physically stop independent of writer gates");
    assert!(fixture.client.is_channel_closed());
    assert!(fixture.client.check_start_barrier().is_err());
    assert!(core.access_snapshot().await.is_err());
    assert_eq!(fixture.auth.load().unwrap(), auth_before);
    assert_eq!(fixture.record.operational().load().unwrap(), runtime_before);
    let state = core.state().await;
    assert!(state.connection.is_none());
    assert_eq!(
        state.phase,
        Phase::Error,
        "transport loss does not confirm credential revocation"
    );
    assert!(core.start(nlm071_options(), 1_700_000_000).await.is_err());
    assert_eq!(fixture.tunnel.1.load(Ordering::SeqCst), 0);
    assert_eq!(core.state().await.phase, Phase::Error);
    assert_eq!(fixture.auth.load().unwrap(), auth_before);
    assert_eq!(fixture.record.operational().load().unwrap(), runtime_before);
}

#[tokio::test]
async fn clean_owner_eof_closes_core_admission_without_stopping_a_supervised_tunnel() {
    use nelomai_client_core::{ClientCore, NoopLogger, Phase};
    let api = ClientApi::new("http://127.0.0.1:9").unwrap();
    let fixture = Fixture::new(api.clone(), true);
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    fixture.client.access(None).await.unwrap();
    fixture.tunnel.4.store(true, Ordering::SeqCst);
    let core = ClientCore::new(
        Arc::new(api),
        Arc::new(fixture.record.operational()),
        fixture.client.clone(),
        fixture.local.clone(),
        Arc::new(NoopLogger),
    );
    let before = fixture.tunnel.0.load(Ordering::SeqCst);
    fixture.parent.revoke_peer();
    tokio::time::timeout(Duration::from_secs(1), async {
        while core.state().await.phase != Phase::Error {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(fixture.tunnel.0.load(Ordering::SeqCst), before);
    assert!(fixture.client.check_start_barrier().is_err());
}

#[tokio::test]
async fn writer_detects_peer_death_without_stopping_a_supervised_tunnel() {
    use nelomai_client_core::{ClientCore, NoopLogger, Phase};
    let api = ClientApi::new("http://127.0.0.1:9").unwrap();
    let fixture = Fixture::new(api.clone(), false);
    let (reader, _keep_read_open) = tokio::io::duplex(8);
    let (writer, peer) = tokio::io::duplex(8);
    drop(peer);
    fixture.tunnel.4.store(true, Ordering::SeqCst);
    let client = Arc::new(PrivateRuntimeAuthClient::new(
        tokio::io::join(reader, writer),
        fixture.child.clone(),
        fixture.local.clone(),
    ));
    let core = ClientCore::new(
        Arc::new(api),
        Arc::new(fixture.record.operational()),
        client.clone(),
        fixture.local.clone(),
        Arc::new(NoopLogger),
    );
    let before = fixture.tunnel.0.load(Ordering::SeqCst);
    let _ = client
        .request(
            AuthRequestV1::State,
            Instant::now() + Duration::from_secs(1),
        )
        .await;
    assert_eq!(client.wait_for_channel_close().await, "peer_write_closed");
    tokio::time::timeout(Duration::from_secs(1), async {
        while core.state().await.phase != Phase::Error {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(fixture.tunnel.0.load(Ordering::SeqCst), before);
    assert!(client.check_start_barrier().is_err());
}

#[tokio::test]
async fn truncated_frame_keeps_supervised_tunnel_but_invalid_frame_stops_it() {
    use nelomai_client_core::{ClientCore, NoopLogger, Phase};
    for (bytes, physical_stop) in [(vec![0], false), (vec![0; 4], true)] {
        let api = ClientApi::new("http://127.0.0.1:9").unwrap();
        let fixture = Fixture::new(api.clone(), false);
        fixture.tunnel.4.store(true, Ordering::SeqCst);
        let (mut peer, socket) = tokio::io::duplex(4096);
        let client = Arc::new(PrivateRuntimeAuthClient::new(
            socket,
            fixture.child.clone(),
            fixture.local.clone(),
        ));
        let core = ClientCore::new(
            Arc::new(api),
            Arc::new(fixture.record.operational()),
            client.clone(),
            fixture.local.clone(),
            Arc::new(NoopLogger),
        );
        let before = fixture.tunnel.0.load(Ordering::SeqCst);
        peer.write_all(&bytes).await.unwrap();
        drop(peer);
        tokio::time::timeout(Duration::from_secs(1), async {
            while core.state().await.phase != Phase::Error {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            fixture.tunnel.0.load(Ordering::SeqCst) > before,
            physical_stop
        );
        assert!(client.check_start_barrier().is_err());
    }
}

#[tokio::test]
async fn non_eof_io_error_inside_frame_stops_a_supervised_tunnel() {
    use nelomai_client_core::{ClientCore, NoopLogger, Phase};
    use std::{
        io,
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, ReadBuf};

    struct HeaderThenError(bool);
    impl AsyncRead for HeaderThenError {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.0 {
                Poll::Ready(Err(io::Error::other("fixture input failure")))
            } else {
                self.0 = true;
                buffer.put_slice(&[0]);
                Poll::Ready(Ok(()))
            }
        }
    }
    let api = ClientApi::new("http://127.0.0.1:9").unwrap();
    let fixture = Fixture::new(api.clone(), false);
    fixture.tunnel.4.store(true, Ordering::SeqCst);
    let client = Arc::new(PrivateRuntimeAuthClient::new(
        tokio::io::join(HeaderThenError(false), tokio::io::sink()),
        fixture.child.clone(),
        fixture.local.clone(),
    ));
    let core = ClientCore::new(
        Arc::new(api),
        Arc::new(fixture.record.operational()),
        client.clone(),
        fixture.local.clone(),
        Arc::new(NoopLogger),
    );
    let before = fixture.tunnel.0.load(Ordering::SeqCst);
    assert_eq!(client.wait_for_channel_close().await, "read_frame_failed");
    tokio::time::timeout(Duration::from_secs(1), async {
        while core.state().await.phase != Phase::Error {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(fixture.tunnel.0.load(Ordering::SeqCst) > before);
}

#[tokio::test]
async fn buffered_peer_eof_only_stops_supervised_tunnel_for_stop_control() {
    let messages = [
        MessageV1::Response(AuthResponseV1::Error {
            error: PrivateError::RecoveryRequired,
        }),
        MessageV1::Control(ControlV1::Prepare {
            incarnation: "synthetic".into(),
        }),
        MessageV1::Control(ControlV1::Stop),
    ];
    for message in messages {
        use nelomai_client_core::{ClientCore, NoopLogger, Phase};
        let api = ClientApi::new("http://127.0.0.1:9").unwrap();
        let fixture = Fixture::new(api.clone(), false);
        let (mut peer, socket) = tokio::io::duplex(4096);
        let client = Arc::new(PrivateRuntimeAuthClient::new(
            socket,
            fixture.child.clone(),
            fixture.local.clone(),
        ));
        let core = ClientCore::new(
            Arc::new(api),
            Arc::new(fixture.record.operational()),
            client.clone(),
            fixture.local.clone(),
            Arc::new(NoopLogger),
        );
        fixture.tunnel.4.store(true, Ordering::SeqCst);
        fixture.local.stop_local_for_transition().await.unwrap();
        let before = fixture.tunnel.0.load(Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_secs(1);
        let request = client.request(AuthRequestV1::State, deadline);
        tokio::pin!(request);
        poll_pending(request.as_mut()).await;
        let sent = read_frame(&mut peer, deadline).await.unwrap();
        let stop_requested = matches!(message, MessageV1::Control(ControlV1::Stop));
        write_frame(&mut peer, FrameV1::new(sent.id, message), deadline)
            .await
            .unwrap();
        drop(peer);
        let expected = if stop_requested {
            Phase::SignedOut
        } else {
            Phase::Error
        };
        tokio::time::timeout(Duration::from_secs(1), async {
            while core.state().await.phase != expected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            fixture.tunnel.0.load(Ordering::SeqCst) > before,
            stop_requested
        );
        assert!(client.check_start_barrier().is_err());
    }
}

#[tokio::test]
async fn nlm071_delayed_logged_out_observation_cannot_turn_new_access_eof_into_logout() {
    nlm071_delayed_logged_out(false, false, false).await;
}

#[derive(Clone, Copy)]
enum Nlm071LogoutEvidenceStage {
    Fresh,
    LateState,
    BufferedPrepare,
    Prepared,
    Committed,
    DelayedState,
    Revoked,
    Stopped,
}

#[tokio::test]
async fn nlm071_logout_evidence_initial_logged_out_buffered_prepare_eof_is_error() {
    nlm071_logout_evidence_eof(Nlm071LogoutEvidenceStage::BufferedPrepare, false).await;
}

#[tokio::test]
async fn nlm071_logout_evidence_initial_logged_out_prepare_eof_is_error() {
    nlm071_logout_evidence_eof(Nlm071LogoutEvidenceStage::Prepared, false).await;
}

#[tokio::test]
async fn nlm071_logout_evidence_initial_logged_out_commit_eof_is_error() {
    nlm071_logout_evidence_eof(Nlm071LogoutEvidenceStage::Committed, false).await;
}

#[tokio::test]
async fn nlm071_logout_evidence_delayed_state_after_prepare_eof_is_error() {
    nlm071_logout_evidence_eof(Nlm071LogoutEvidenceStage::DelayedState, false).await;
}

#[tokio::test]
async fn nlm071_logout_evidence_delayed_state_after_expired_prepare_eof_is_error() {
    nlm071_logout_evidence_eof(Nlm071LogoutEvidenceStage::DelayedState, true).await;
}

#[tokio::test]
async fn nlm071_logout_evidence_revoke_cleanup_prepare_eof_remains_signed_out() {
    for expire in [false, true] {
        nlm071_logout_evidence_eof(Nlm071LogoutEvidenceStage::Revoked, expire).await;
    }
}

#[tokio::test]
async fn nlm071_logout_evidence_stop_cleanup_prepare_eof_remains_signed_out() {
    for expire in [false, true] {
        nlm071_logout_evidence_eof(Nlm071LogoutEvidenceStage::Stopped, expire).await;
    }
}

#[tokio::test]
async fn nlm071_logout_evidence_fresh_logged_out_eof_remains_signed_out() {
    nlm071_logout_evidence_eof(Nlm071LogoutEvidenceStage::Fresh, false).await;
}

#[tokio::test]
async fn android_tile_timeout_late_logout_cannot_confirm_eof() {
    nlm071_logout_evidence_eof(Nlm071LogoutEvidenceStage::LateState, false).await;
}

// Exercise the actual reader, admission record and shared CoreLocalStop. The
// peer supplies ordered frames so EOF lands before any validated Access/Grant.
async fn nlm071_logout_evidence_eof(stage: Nlm071LogoutEvidenceStage, expire: bool) {
    use nelomai_client_core::{ClientCore, NoopLogger, Phase};
    use Nlm071LogoutEvidenceStage::*;
    let api = ClientApi::new("http://127.0.0.1:9").unwrap();
    let fixture = Fixture::new(api.clone(), false);
    let (old_stamp, _) = fixture.broker.observe_stamped().await.unwrap();
    let writers = fixture.local.runtime_writer_gates();
    let child = Arc::new(ChildAdmission::new(
        "logout-evidence-child".into(),
        writers.clone(),
        Arc::new(RuntimeRecordInventory::new(fixture.record.clone(), vec![])),
    ));
    let (mut peer, socket) = private_socketpair().unwrap();
    let client = Arc::new(PrivateRuntimeAuthClient::new(
        socket,
        child.clone(),
        fixture.local.clone(),
    ));
    let core = ClientCore::new(
        Arc::new(api),
        Arc::new(fixture.record.operational()),
        client.clone(),
        fixture.local.clone(),
        Arc::new(NoopLogger),
    );
    fixture.local.stop_local_for_transition().await.unwrap();
    let deadline = Instant::now() + REQUEST_BUDGET;
    let initial = tokio::spawn({
        let client = client.clone();
        async move { client.state().await }
    });
    let initial_request = read_frame(&mut peer, deadline).await.unwrap();
    assert!(matches!(
        initial_request.message,
        MessageV1::Request(AuthRequestV1::State)
    ));
    if matches!(stage, LateState) {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(12)).await;
        tokio::time::resume();
    }
    let deadline = Instant::now() + REQUEST_BUDGET;
    write_frame(
        &mut peer,
        FrameV1::new(
            initial_request.id,
            MessageV1::Response(AuthResponseV1::State {
                stamp: old_stamp.clone(),
                state: RuntimeAuthState::LoggedOut,
            }),
        ),
        deadline,
    )
    .await
    .unwrap();
    if matches!(stage, LateState) {
        assert!(initial.await.unwrap().is_err());
    } else {
        assert_eq!(initial.await.unwrap().unwrap(), RuntimeAuthState::LoggedOut);
    }

    let delayed = if matches!(stage, DelayedState) {
        let task = tokio::spawn({
            let client = client.clone();
            async move { client.state().await }
        });
        let request = read_frame(&mut peer, deadline).await.unwrap();
        assert!(matches!(
            request.message,
            MessageV1::Request(AuthRequestV1::State)
        ));
        Some((task, request.id))
    } else {
        None
    };
    let login = if matches!(stage, BufferedPrepare | Prepared | Committed | DelayedState) {
        let task = tokio::spawn({
            let client = client.clone();
            async move {
                client
                    .login(RuntimeLogin {
                        login: "synthetic".into(),
                        password: "synthetic".into(),
                        device_name: "fixture".into(),
                    })
                    .await
            }
        });
        let request = read_frame(&mut peer, deadline).await.unwrap();
        assert!(matches!(
            request.message,
            MessageV1::Request(AuthRequestV1::Login { .. })
        ));
        Some(task)
    } else {
        None
    };
    if matches!(stage, Revoked | Stopped) {
        let control = if matches!(stage, Revoked) {
            ControlV1::Revoke
        } else {
            ControlV1::Stop
        };
        write_frame(
            &mut peer,
            FrameV1::new(900, MessageV1::Control(control)),
            deadline,
        )
        .await
        .unwrap();
        if matches!(stage, Stopped) {
            assert!(matches!(
                read_frame(&mut peer, deadline).await.unwrap().message,
                MessageV1::Ack(ControlAckV1::Done)
            ));
            assert_eq!(core.state().await.phase, Phase::SignedOut);
        }
    }
    let scope = RuntimeAuthScope {
        auth_epoch: 1,
        family: "synthetic".into(),
        identity: RuntimeTarget {
            container_version: "0.2.16".into(),
            runtime_version: "0.2.16".into(),
            runtime_contract_version: 1,
            runtime_slot: RuntimeSlot::Stable,
        }
        .identity(Some(1))
        .unwrap(),
    };
    if !matches!(stage, Fresh | LateState | BufferedPrepare) {
        write_frame(
            &mut peer,
            FrameV1::new(
                901,
                MessageV1::Control(ControlV1::Prepare {
                    incarnation: "logout-evidence-child".into(),
                }),
            ),
            if expire {
                Instant::now() + Duration::from_millis(50)
            } else {
                deadline
            },
        )
        .await
        .unwrap();
        let MessageV1::Ack(ControlAckV1::Prepared { lease }) =
            read_frame(&mut peer, deadline).await.unwrap().message
        else {
            panic!("actual child lease expected");
        };
        assert!(writers.lifecycle().try_lock().is_err());
        if matches!(stage, Committed) {
            // The owner persists authenticated credentials before Commit; EOF
            // without Grant must preserve them and present a channel error.
            let mut auth = fixture.auth.load().unwrap().unwrap();
            auth.auth_epoch = scope.auth_epoch;
            auth.access_token = Some("synthetic-access".into());
            auth.refresh_token = Some("synthetic-refresh".into());
            auth.confirmed_identity = Some(scope.identity.clone());
            auth.session_generation = Some(1);
            fixture.auth.save(&auth).unwrap();
            write_frame(
                &mut peer,
                FrameV1::new(
                    902,
                    MessageV1::Control(ControlV1::CommitAdmission {
                        lease,
                        scope: scope.clone(),
                    }),
                ),
                deadline,
            )
            .await
            .unwrap();
            assert!(matches!(
                read_frame(&mut peer, deadline).await.unwrap().message,
                MessageV1::Ack(ControlAckV1::Committed)
            ));
        }
        if expire {
            tokio::time::timeout(Duration::from_secs(1), async {
                while writers.lifecycle().try_lock().is_err() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("reader timer must expire the actual prepared lease");
        }
    }
    if let Some((task, request_id)) = delayed {
        write_frame(
            &mut peer,
            FrameV1::new(
                request_id,
                MessageV1::Response(AuthResponseV1::State {
                    stamp: old_stamp,
                    state: RuntimeAuthState::LoggedOut,
                }),
            ),
            deadline,
        )
        .await
        .unwrap();
        assert_eq!(task.await.unwrap().unwrap(), RuntimeAuthState::LoggedOut);
    }
    assert!(child.check(&scope).is_err());
    let auth_before = fixture.auth.load().unwrap();
    let runtime_before = fixture.record.operational().load().unwrap();
    let stops = fixture.tunnel.0.load(Ordering::SeqCst);
    if matches!(stage, BufferedPrepare) {
        write_frame(
            &mut peer,
            FrameV1::new(
                901,
                MessageV1::Control(ControlV1::Prepare {
                    incarnation: "logout-evidence-child".into(),
                }),
            ),
            deadline,
        )
        .await
        .unwrap();
    }
    drop(peer);
    if let Some(login) = login {
        assert!(login.await.unwrap().is_err());
    }
    tokio::time::timeout(Duration::from_secs(1), async {
        while fixture.tunnel.0.load(Ordering::SeqCst) == stops {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(writers.lifecycle().try_lock().is_ok());
    assert!(client.check_start_barrier().is_err());
    assert!(core.state().await.connection.is_none());
    assert_eq!(fixture.auth.load().unwrap(), auth_before);
    assert_eq!(fixture.record.operational().load().unwrap(), runtime_before);
    let expected = if matches!(stage, Fresh | Revoked | Stopped) {
        Phase::SignedOut
    } else {
        Phase::Error
    };
    assert_eq!(
        core.state().await.phase,
        expected,
        "only fresh LoggedOut or explicit Revoke/Stop confirms logout at EOF"
    );
}

#[tokio::test]
async fn nlm071_delayed_logged_out_after_grant_cannot_claim_logout() {
    nlm071_delayed_logged_out(true, false, false).await;
}

#[tokio::test]
async fn nlm071_delayed_logged_out_after_grant_and_expired_prepare_cannot_claim_logout() {
    nlm071_delayed_logged_out(true, true, false).await;
}

#[tokio::test]
async fn grant_after_transition_clears_stop_evidence_for_supervised_tunnel() {
    nlm071_delayed_logged_out(true, false, true).await;
}

async fn nlm071_delayed_logged_out(grant_control: bool, expired_prepare: bool, transition: bool) {
    use nelomai_client_core::{ClientCore, NoopLogger, Phase};
    let api = ClientApi::new("http://127.0.0.1:9").unwrap();
    let fixture = Fixture::new(api.clone(), true);
    let old = Fixture::new(api.clone(), false);
    let (old_stamp, _) = old.broker.observe_stamped().await.unwrap();
    let (stamp, observation) = fixture.broker.observe_stamped().await.unwrap();
    let access = observation.access.unwrap();
    let child = Arc::new(ChildAdmission::new(
        "delayed-state-child".into(),
        fixture.local.runtime_writer_gates(),
        Arc::new(RuntimeRecordInventory::new(fixture.record.clone(), vec![])),
    ));
    let (mut peer, socket) = private_socketpair().unwrap();
    let client = Arc::new(PrivateRuntimeAuthClient::new(
        socket,
        child.clone(),
        fixture.local.clone(),
    ));
    let core = ClientCore::new(
        Arc::new(api),
        Arc::new(fixture.record.operational()),
        client.clone(),
        fixture.local.clone(),
        Arc::new(NoopLogger),
    );
    fixture.local.stop_local_for_transition().await.unwrap();
    let before = fixture.auth.load().unwrap();
    let deadline = Instant::now() + REQUEST_BUDGET;
    if transition {
        write_frame(
            &mut peer,
            FrameV1::new(800, MessageV1::Control(ControlV1::StopForTransition)),
            deadline,
        )
        .await
        .unwrap();
        assert!(matches!(
            read_frame(&mut peer, deadline).await.unwrap().message,
            MessageV1::Ack(ControlAckV1::Done)
        ));
        fixture.tunnel.4.store(true, Ordering::SeqCst);
    }
    let delayed = tokio::spawn({
        let client = client.clone();
        async move { client.state().await }
    });
    let delayed_request = read_frame(&mut peer, deadline).await.unwrap();
    assert!(matches!(
        delayed_request.message,
        MessageV1::Request(AuthRequestV1::State)
    ));
    let newer = tokio::spawn({
        let client = client.clone();
        let stamp = stamp.clone();
        async move {
            client
                .request(
                    AuthRequestV1::AccessToken {
                        stamp: Some(stamp),
                        stale: None,
                    },
                    deadline,
                )
                .await
        }
    });
    let newer_request = read_frame(&mut peer, deadline).await.unwrap();
    let scope = transport::scope(&access);
    let lease = child
        .prepare(newer_request.id, "delayed-state-child", deadline)
        .await
        .unwrap();
    child.commit(&lease, &scope).unwrap();
    let response = AuthResponseV1::Access { stamp, access };
    let frame = if grant_control {
        FrameV1::new(
            900,
            MessageV1::Control(ControlV1::Grant {
                lease,
                scope: scope.clone(),
                response: Box::new(Some((newer_request.id, response))),
            }),
        )
    } else {
        child.grant(&lease, &scope).unwrap();
        FrameV1::new(newer_request.id, MessageV1::Response(response))
    };
    write_frame(&mut peer, frame, deadline).await.unwrap();
    assert!(matches!(
        newer.await.unwrap().unwrap(),
        AuthResponseV1::Access { .. }
    ));
    if expired_prepare {
        write_frame(
            &mut peer,
            FrameV1::new(
                901,
                MessageV1::Control(ControlV1::Prepare {
                    incarnation: "delayed-state-child".into(),
                }),
            ),
            Instant::now() + Duration::from_millis(50),
        )
        .await
        .unwrap();
        let ack = read_frame(&mut peer, deadline).await.unwrap();
        assert!(matches!(
            ack.message,
            MessageV1::Ack(ControlAckV1::Prepared { .. })
        ));
        tokio::time::sleep(Duration::from_millis(75)).await;
        child.expire();
    }
    // This old observation arrives after the new validated Access response.
    // It is not a Revoke/Stop control and must not retire the newer scope.
    write_frame(
        &mut peer,
        FrameV1::new(
            delayed_request.id,
            MessageV1::Response(AuthResponseV1::State {
                stamp: old_stamp,
                state: RuntimeAuthState::LoggedOut,
            }),
        ),
        deadline,
    )
    .await
    .unwrap();
    assert_eq!(delayed.await.unwrap().unwrap(), RuntimeAuthState::LoggedOut);
    assert_eq!(child.check(&scope).is_ok(), !expired_prepare);
    let stops = fixture.tunnel.0.load(Ordering::SeqCst);
    drop(peer);
    tokio::time::timeout(Duration::from_secs(1), async {
        while core.state().await.phase != Phase::Error {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(fixture.tunnel.0.load(Ordering::SeqCst) > stops, !transition);
    assert!(client.check_start_barrier().is_err());
    assert_eq!(fixture.auth.load().unwrap(), before);
}

#[tokio::test]
async fn nlm071_pending_refresh_preflight_wait_returns_pending_with_exact_ticket() {
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let router = axum::Router::new().fallback(move || {
        let observed = observed.clone();
        async move {
            observed.fetch_add(1, Ordering::SeqCst);
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        }
    });
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let fixture = Fixture::new(api, true);
    let mut auth = fixture.auth.load().unwrap().unwrap();
    auth.broker.as_mut().unwrap().confirmed_device_id = Some("device".into());
    fixture.auth.save(&auth).unwrap();
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    let access = fixture.client.access(None).await.unwrap();
    assert!(fixture.broker.access_token(Some(&access)).await.is_err());
    let before = fixture.auth.load().unwrap();
    assert!(before
        .as_ref()
        .unwrap()
        .broker
        .as_ref()
        .unwrap()
        .pending_request
        .is_some());
    let held = crate::auth_broker::hold_test_issuance(&fixture.broker).await;
    let started = Instant::now();
    let result = fixture
        .client
        .request(
            AuthRequestV1::AccessToken {
                stamp: Some(crate::ScopeStamp::from_access(&access)),
                stale: Some(access),
            },
            started + REQUEST_BUDGET,
        )
        .await;
    assert!(
        matches!(result, Err(PrivateError::RefreshPending)),
        "{result:?}"
    );
    assert!(started.elapsed() < REQUEST_BUDGET);
    assert_eq!(fixture.auth.load().unwrap(), before);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(fixture.parent.is_connected());
    assert_eq!(
        fixture.client.state().await.unwrap(),
        RuntimeAuthState::RecoveryRequired
    );
    drop(held);
    server.abort();
}

#[tokio::test]
async fn nlm071_fresh_logged_out_observation_then_eof_stays_signed_out() {
    nlm071_logged_out_eof(false).await;
}

#[tokio::test]
async fn nlm071_reopened_completed_logout_observation_then_eof_stays_signed_out() {
    nlm071_logged_out_eof(true).await;
}

async fn nlm071_logged_out_eof(reopened: bool) {
    use nelomai_client_core::{ClientCore, NoopLogger, Phase};
    let (api, _, server) = logout_panel().await;
    let fixture = if reopened {
        let previous = Fixture::new(api.clone(), true);
        previous
            .parent
            .admit_empty_current(&previous.broker)
            .await
            .unwrap();
        previous.client.access(None).await.unwrap();
        previous.broker.logout().await.unwrap();
        assert_eq!(
            previous.auth.load().unwrap().unwrap().logout_state,
            LogoutState::LoggedOut
        );
        Fixture::from_records(
            previous._root,
            api.clone(),
            previous.auth_backend,
            previous.runtime_backend,
            None,
            None,
        )
    } else {
        Fixture::new(api.clone(), false)
    };
    let core = ClientCore::new(
        Arc::new(api),
        Arc::new(fixture.record.operational()),
        fixture.client.clone(),
        fixture.local.clone(),
        Arc::new(NoopLogger),
    );
    assert_eq!(
        fixture.client.state().await.unwrap(),
        RuntimeAuthState::LoggedOut
    );
    let before = fixture.auth.load().unwrap();
    let stops = fixture.tunnel.0.load(Ordering::SeqCst);
    fixture.parent.revoke_peer(); // New channel has seen no Revoke/Stop control.
    tokio::time::timeout(Duration::from_secs(1), async {
        while fixture.tunnel.0.load(Ordering::SeqCst) == stops {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(core.state().await.phase, Phase::SignedOut);
    assert!(core.state().await.connection.is_none());
    assert!(fixture.client.check_start_barrier().is_err());
    assert_eq!(fixture.auth.load().unwrap(), before);
    server.abort();
}

#[tokio::test]
async fn nlm071_http_timeout_returns_pending_before_ipc_deadline_and_keeps_channel_usable() {
    nlm071_bounded_refresh(false, false).await;
}

#[tokio::test]
async fn nlm071_expired_replay_shares_http_deadline_and_keeps_successor_pending() {
    nlm071_bounded_refresh(true, false).await;
}

#[tokio::test]
async fn nlm071_short_remaining_budget_does_not_issue_http_or_close_usable_channel() {
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let router = axum::Router::new().fallback(move || {
        let observed = observed.clone();
        async move {
            observed.fetch_add(1, Ordering::SeqCst);
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        }
    });
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let fixture = Fixture::new(api, true);
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    let access = fixture.client.access(None).await.unwrap();
    let before = fixture.auth.load().unwrap();
    // Exercise a genuinely shortened advertised remaining_ms, not a fresh
    // 10s timeout at the owner. There is no room for issuance plus reply margin.
    let result = fixture
        .client
        .request(
            AuthRequestV1::AccessToken {
                stamp: Some(crate::ScopeStamp::from_access(&access)),
                stale: Some(access),
            },
            Instant::now() + Duration::from_millis(500),
        )
        .await;
    assert!(matches!(result, Err(PrivateError::Cancelled)), "{result:?}");
    assert_eq!(fixture.auth.load().unwrap(), before);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(fixture.parent.is_connected());
    assert_eq!(
        fixture.client.state().await.unwrap(),
        RuntimeAuthState::Active
    );
    server.abort();
}

fn nlm071_options() -> nelomai_client_core::ConnectOptions {
    use nelomai_contracts::{EgressMode, Layer, RouteMode, TicConnectionMode};
    nelomai_client_core::ConnectOptions {
        layer: Layer::Stray,
        tic_connection_mode: TicConnectionMode::Dynamic,
        route_mode: RouteMode::Standalone,
        egress_mode: EgressMode::Ipv4,
        probes: Vec::new(),
        allow_alternate: false,
    }
}

#[tokio::test]
async fn android_refresh_server_error_distinguishes_backoff_and_rejection() {
    use axum::http::StatusCode;
    use nelomai_client_core::{CoreApiError, CoreError};
    for (status, backoff, recover) in [
        (StatusCode::BAD_GATEWAY, false, true),
        (StatusCode::INTERNAL_SERVER_ERROR, false, true),
        (StatusCode::SERVICE_UNAVAILABLE, true, false),
        (StatusCode::TOO_MANY_REQUESTS, true, false),
        (StatusCode::UNAUTHORIZED, false, false),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let router = axum::Router::new().route(
            "/api/client/v1/auth/refresh",
            axum::routing::post(move || async move {
                let body = if status == StatusCode::BAD_GATEWAY {
                    "gateway"
                } else {
                    r#"{"request_id":"synthetic","code":"synthetic","message":"synthetic"}"#
                };
                let mut headers = axum::http::HeaderMap::new();
                if backoff {
                    headers.insert("retry-after", axum::http::HeaderValue::from_static("30"));
                }
                (status, headers, body)
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let fixture = Fixture::new(api, true);
        fixture
            .broker
            .test_android_refresh
            .store(true, Ordering::Relaxed);
        fixture
            .parent
            .admit_empty_current(&fixture.broker)
            .await
            .unwrap();
        let old = fixture.client.access(None).await.unwrap();
        let result = fixture.client.access(Some(&old)).await;
        server.abort();
        if recover {
            assert!(
                matches!(result, Err(CoreError::AuthRecoveryRequired)),
                "{status}"
            );
        } else {
            assert!(
                matches!(result, Err(CoreError::Api(CoreApiError::Retryable))),
                "{status}"
            );
        }
    }
}

#[tokio::test]
async fn android_refresh_disconnect_after_issue_requires_recovery() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let fixture = Fixture::new(api, true);
    fixture
        .broker
        .test_android_refresh
        .store(true, Ordering::Relaxed);
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    let old = fixture.client.access(None).await.unwrap();
    let server = tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut byte = [0];
        socket.read_exact(&mut byte).await.unwrap();
    });
    let result = fixture.client.access(Some(&old)).await;
    assert!(matches!(
        result,
        Err(nelomai_client_core::CoreError::AuthRecoveryRequired)
    ));
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        fixture.client.state().await.unwrap(),
        RuntimeAuthState::RecoveryRequired
    );
}

#[tokio::test]
async fn android_start_refresh_deadline_preserves_owner_fence() {
    nlm071_bounded_refresh(false, true).await;
}

async fn nlm071_bounded_refresh(expired_replay: bool, android_start: bool) {
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let requests = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
    let received = requests.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let router = axum::Router::new().route(
        if android_start { "/api/client/v1/auth/refresh" } else { "/api/client/v1/auth/refresh-recoverable" },
        axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
            let observed = observed.clone();
            let received = received.clone();
            async move {
                received.lock().unwrap().push(body);
                let call = observed.fetch_add(1, Ordering::SeqCst);
                // Each HTTP operation fits 10s individually. Expired replay
                // needs a second one under the SAME IPC operation deadline.
                tokio::time::sleep(Duration::from_secs(if expired_replay { 5 } else { 9 })).await;
                axum::Json(serde_json::json!({
                    "api_version":"1", "request_id":"synthetic", "token_type":"Bearer",
                    "access_token":"recovered-access", "access_expires_in":if expired_replay && call == 0 { 0 } else { 900 },
                    "refresh_token":"recovered-refresh", "refresh_expires_in":3600,
                    "access":{"state":"active","can_login":true,"can_connect":true,"expires_at":null},
                    "device":{"id":"device","name":"synthetic","platform":"macos",
                        "container_version":"0.2.16","runtime_version":"0.2.16",
                        "runtime_contract_version":1,"runtime_slot":"stable","session_generation":1}
                }))
            }
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let pause = Arc::new(AdmissionPause {
        after_commit: false,
        delay_access: false,
        scope_delay: Duration::from_millis(600),
        entered: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
        grants: AtomicUsize::new(0),
    });
    let fixture = Fixture::with_pause(api, true, None, Some(pause));
    fixture
        .broker
        .test_android_refresh
        .store(android_start, Ordering::Relaxed);
    let mut auth = fixture.auth.load().unwrap().unwrap();
    auth.broker.as_mut().unwrap().confirmed_device_id = Some("device".into());
    fixture.auth.save(&auth).unwrap();
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    let old = fixture.client.access(None).await.unwrap();
    let started = Instant::now();
    if android_start {
        assert!(matches!(
            fixture.client.access(Some(&old)).await,
            Err(nelomai_client_core::CoreError::AuthRecoveryRequired)
        ));
    } else {
        let result = fixture
            .client
            .request(
                AuthRequestV1::AccessToken {
                    stamp: Some(crate::ScopeStamp::from_access(&old)),
                    stale: Some(old.clone()),
                },
                started + REQUEST_BUDGET,
            )
            .await;

        assert!(
            matches!(result, Err(PrivateError::RefreshPending)),
            "owner must deliver pending instead of closing the peer: {result:?}"
        );
    }
    server.abort();
    assert!(started.elapsed() < REQUEST_BUDGET);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        if expired_replay { 2 } else { 1 }
    );
    assert!(fixture.parent.is_connected());
    assert!(fixture.client.check_start_barrier().is_ok());
    // The transport can answer further requests, but pending auth is never a
    // grant to Start or a reason to retry an ordinary old refresh token.
    assert_eq!(
        fixture.client.state().await.unwrap(),
        RuntimeAuthState::RecoveryRequired
    );
    assert_eq!(
        fixture.client.state().await.unwrap(),
        RuntimeAuthState::RecoveryRequired
    );
    let auth = fixture.auth.load().unwrap().unwrap();
    let pending = auth.broker.unwrap().pending_request.unwrap();
    assert_eq!(pending.kind, BrokerRequestKind::Refresh);
    let received = requests.lock().unwrap();
    if android_start {
        assert!(pending.refresh.is_none());
        assert!(received[0].get("operation_id").is_none());
    } else {
        assert_eq!(
            pending.operation_id,
            received.last().unwrap()["operation_id"].as_str().unwrap()
        );
    }
    assert_eq!(received[0]["refresh_token"], "synthetic-refresh");
    assert_eq!(auth.logout_state, LogoutState::Active);
    assert_eq!(
        auth.access_token.as_deref(),
        Some(if expired_replay {
            "recovered-access"
        } else {
            "synthetic-access"
        })
    );
    if expired_replay {
        assert_eq!(received[1]["refresh_token"], "recovered-refresh");
        assert_ne!(received[0]["operation_id"], received[1]["operation_id"]);
    }
}

#[tokio::test]
async fn login_diagnostics_preserve_private_failure_before_core_conversion() {
    // Real private frames and real RuntimeAuthProvider::login, not the diagnostic mapper alone.
    for (during_state, error, expected_stage) in [
        (true, PrivateError::Closed, PrivateLoginStage::State),
        (false, PrivateError::Closed, PrivateLoginStage::Request),
        (false, PrivateError::Cancelled, PrivateLoginStage::Request),
    ] {
        let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), false);
        let stop = CoreLocalStop::new(Arc::new(Tunnel::default()));
        let child = Arc::new(ChildAdmission::new(
            "diagnostic-child".into(),
            stop.runtime_writer_gates(),
            Arc::new(RuntimeRecordInventory::new(fixture.record.clone(), vec![])),
        ));
        let (mut peer, socket) = private_socketpair().unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let observed = events.clone();
        let client = PrivateRuntimeAuthClient::new(socket, child, stop)
            .with_login_failure_observer(move |stage, error| {
                observed.lock().unwrap().push((stage, error))
            });
        let login = tokio::spawn(async move {
            client
                .login(RuntimeLogin {
                    login: "must-not-enter-diagnostics".into(),
                    password: "must-not-enter-diagnostics".into(),
                    device_name: "must-not-enter-diagnostics".into(),
                })
                .await
        });
        let deadline = Instant::now() + REQUEST_BUDGET;
        let mut request = read_frame(&mut peer, deadline).await.unwrap();
        assert!(matches!(
            request.message,
            MessageV1::Request(AuthRequestV1::State)
        ));
        if !during_state {
            let (stamp, _) = fixture.broker.observe_stamped().await.unwrap();
            write_frame(
                &mut peer,
                FrameV1::new(
                    request.id,
                    MessageV1::Response(AuthResponseV1::State {
                        stamp,
                        state: RuntimeAuthState::LoggedOut,
                    }),
                ),
                deadline,
            )
            .await
            .unwrap();
            request = read_frame(&mut peer, deadline).await.unwrap();
            assert!(matches!(
                request.message,
                MessageV1::Request(AuthRequestV1::Login { .. })
            ));
        }
        if error == PrivateError::Closed {
            drop(peer); // Actual transport loss, not an owner-supplied Closed response.
        } else {
            write_frame(
                &mut peer,
                FrameV1::new(
                    request.id,
                    MessageV1::Response(AuthResponseV1::Error { error }),
                ),
                deadline,
            )
            .await
            .unwrap();
        }
        use nelomai_client_core::CoreError;
        match (error, login.await.unwrap()) {
            (PrivateError::Closed, Err(CoreError::AuthRecoveryRequired))
                if !cfg!(target_os = "android") => {}
            (_, Err(CoreError::StartCancelled))
                if error == PrivateError::Cancelled || cfg!(target_os = "android") => {}
            (_, result) => panic!("unexpected Login result for {error:?}: {result:?}"),
        }
        assert_eq!(*events.lock().unwrap(), vec![(expected_stage, error)]);
    }
}

#[tokio::test]
async fn pre_login_state_reply_cannot_restore_stamp_after_server_rejection() {
    let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), false);
    let (mut peer, socket) = private_socketpair().unwrap();
    let client = Arc::new(PrivateRuntimeAuthClient::new(
        socket,
        fixture.child.clone(),
        fixture.local.clone(),
    ));
    let (stamp, _) = fixture.broker.observe_stamped().await.unwrap();
    let deadline = Instant::now() + REQUEST_BUDGET;
    let c = client.clone();
    let initial = tokio::spawn(async move { c.state().await });
    let request = read_frame(&mut peer, deadline).await.unwrap();
    write_frame(
        &mut peer,
        FrameV1::new(
            request.id,
            MessageV1::Response(AuthResponseV1::State {
                stamp: stamp.clone(),
                state: RuntimeAuthState::LoggedOut,
            }),
        ),
        deadline,
    )
    .await
    .unwrap();
    initial.await.unwrap().unwrap();
    let c = client.clone();
    let delayed = tokio::spawn(async move { c.state().await });
    let old_request = read_frame(&mut peer, deadline).await.unwrap();
    let c = client.clone();
    let login = tokio::spawn(async move {
        c.login(RuntimeLogin {
            login: "synthetic".into(),
            password: "synthetic".into(),
            device_name: "fixture".into(),
        })
        .await
    });
    let request = read_frame(&mut peer, deadline).await.unwrap();
    assert!(matches!(
        request.message,
        MessageV1::Request(AuthRequestV1::Login { .. })
    ));
    write_frame(
        &mut peer,
        FrameV1::new(
            request.id,
            MessageV1::Response(AuthResponseV1::Error {
                error: PrivateError::Service,
            }),
        ),
        deadline,
    )
    .await
    .unwrap();
    assert!(login.await.unwrap().is_err());
    write_frame(
        &mut peer,
        FrameV1::new(
            old_request.id,
            MessageV1::Response(AuthResponseV1::State {
                stamp,
                state: RuntimeAuthState::LoggedOut,
            }),
        ),
        deadline,
    )
    .await
    .unwrap();
    delayed.await.unwrap().unwrap();
    let c = client.clone();
    let retry = tokio::spawn(async move {
        c.login(RuntimeLogin {
            login: "corrected".into(),
            password: "synthetic".into(),
            device_name: "fixture".into(),
        })
        .await
    });
    let request = read_frame(&mut peer, deadline).await.unwrap();
    assert!(
        matches!(request.message, MessageV1::Request(AuthRequestV1::State)),
        "late pre-login state must not restore an obsolete stamp"
    );
    drop(peer);
    assert!(retry.await.unwrap().is_err());
}

#[tokio::test]
async fn fresh_state_before_login_rejection_still_fences_older_state() {
    for rejection in [
        AuthResponseV1::Error {
            error: PrivateError::Service,
        },
        AuthResponseV1::LoginRejected {
            reason: nelomai_client_api::LoginRejection::InvalidCredentials,
        },
        AuthResponseV1::LoginRejected {
            reason: nelomai_client_api::LoginRejection::DeviceLimitReached,
        },
    ] {
        let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), false);
        let (mut peer, socket) = private_socketpair().unwrap();
        let client = Arc::new(PrivateRuntimeAuthClient::new(
            socket,
            fixture.child.clone(),
            fixture.local.clone(),
        ));
        let (stamp, _) = fixture.broker.observe_stamped().await.unwrap();
        let deadline = Instant::now() + REQUEST_BUDGET;
        let c = client.clone();
        let initial = tokio::spawn(async move { c.state().await });
        let request = read_frame(&mut peer, deadline).await.unwrap();
        write_frame(
            &mut peer,
            FrameV1::new(
                request.id,
                MessageV1::Response(AuthResponseV1::State {
                    stamp: stamp.clone(),
                    state: RuntimeAuthState::LoggedOut,
                }),
            ),
            deadline,
        )
        .await
        .unwrap();
        initial.await.unwrap().unwrap();
        let c = client.clone();
        let delayed = tokio::spawn(async move { c.state().await });
        let old_request = read_frame(&mut peer, deadline).await.unwrap();
        let c = client.clone();
        let login = tokio::spawn(async move {
            c.login(RuntimeLogin {
                login: "synthetic".into(),
                password: "synthetic".into(),
                device_name: "fixture".into(),
            })
            .await
        });
        let request = read_frame(&mut peer, deadline).await.unwrap();
        assert!(matches!(
            request.message,
            MessageV1::Request(AuthRequestV1::Login { .. })
        ));
        // Auth epoch already advanced while HTTP was in flight. A concurrent
        // observation can cache it before the login error continuation runs.
        let mut fresh_json = serde_json::to_value(&stamp).unwrap();
        fresh_json["epoch"] = serde_json::json!(fresh_json["epoch"].as_u64().unwrap() + 1);
        let fresh_stamp: ScopeStamp = serde_json::from_value(fresh_json).unwrap();
        let c = client.clone();
        let fresh = tokio::spawn(async move { c.state().await });
        let fresh_request = read_frame(&mut peer, deadline).await.unwrap();
        write_frame(
            &mut peer,
            FrameV1::new(
                fresh_request.id,
                MessageV1::Response(AuthResponseV1::State {
                    stamp: fresh_stamp.clone(),
                    state: RuntimeAuthState::AuthenticationOutcomeUnknown,
                }),
            ),
            deadline,
        )
        .await
        .unwrap();
        fresh.await.unwrap().unwrap();
        write_frame(
            &mut peer,
            FrameV1::new(request.id, MessageV1::Response(rejection)),
            deadline,
        )
        .await
        .unwrap();
        assert!(login.await.unwrap().is_err());
        write_frame(
            &mut peer,
            FrameV1::new(
                old_request.id,
                MessageV1::Response(AuthResponseV1::State {
                    stamp,
                    state: RuntimeAuthState::LoggedOut,
                }),
            ),
            deadline,
        )
        .await
        .unwrap();
        delayed.await.unwrap().unwrap();
        let c = client.clone();
        let retry = tokio::spawn(async move {
            c.login(RuntimeLogin {
                login: "corrected".into(),
                password: "synthetic".into(),
                device_name: "fixture".into(),
            })
            .await
        });
        let request = read_frame(&mut peer, deadline).await.unwrap();
        match request.message {
            MessageV1::Request(AuthRequestV1::Login { stamp, .. }) => assert_eq!(
                stamp,
                Some(fresh_stamp),
                "late State must not replace the newer stamp"
            ),
            other => panic!("retry must preserve the already observed fresh stamp: {other:?}"),
        }
        drop(peer);
        assert!(retry.await.unwrap().is_err());
    }
}

#[tokio::test]
async fn migrated_credentials_without_confirmed_identity_still_require_recovery() {
    let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), false);
    let mut auth = fixture.auth.load().unwrap().unwrap();
    auth.access_token = Some("legacy-access".into());
    auth.refresh_token = Some("legacy-refresh".into());
    fixture.auth.save(&auth).unwrap();

    assert_eq!(
        fixture.client.state().await.unwrap(),
        RuntimeAuthState::RecoveryRequired
    );
}

#[tokio::test]
async fn pending_auth_cleanup_is_not_mislabeled_as_pristine_logout() {
    let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), false);
    let mut auth = fixture.auth.load().unwrap().unwrap();
    auth.broker.as_mut().unwrap().pending_push_cleanup_epoch = Some(0);
    fixture.auth.save(&auth).unwrap();

    assert_eq!(
        fixture.client.state().await.unwrap(),
        RuntimeAuthState::RecoveryRequired
    );
}

struct AdmissionPause {
    after_commit: bool,
    delay_access: bool,
    scope_delay: Duration,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
    grants: AtomicUsize,
}
impl AdmissionPause {
    fn sockets(self: &Arc<Self>) -> (tokio::net::UnixStream, tokio::net::UnixStream) {
        let (owner, upstream) = private_socketpair().unwrap();
        let (downstream, child) = private_socketpair().unwrap();
        let (mut from_owner, mut to_owner) = upstream.into_split();
        let (mut from_child, mut to_child) = downstream.into_split();
        let observe = self.clone();
        tokio::spawn(async move {
            let mut delayed_access = None;
            let mut access_seen = false;
            loop {
                let Ok(frame) = read_frame(&mut from_owner, Instant::now() + REQUEST_BUDGET).await
                else {
                    break;
                };
                let deadline = Instant::now() + Duration::from_millis(frame.remaining_ms);
                if matches!(frame.message, MessageV1::Control(ControlV1::Grant { .. })) {
                    observe.grants.fetch_add(1, Ordering::SeqCst);
                }
                // Reproduce an Access response overtaken by recovery Prepare,
                // after its owner's final CheckScope already succeeded. Both
                // endpoints and every frame are real; only delivery is delayed.
                if observe.delay_access
                    && !access_seen
                    && matches!(
                        frame.message,
                        MessageV1::Response(AuthResponseV1::Access { .. })
                    )
                {
                    access_seen = true;
                    delayed_access = Some((frame, deadline));
                    observe.entered.notify_one();
                    continue;
                }
                if matches!(
                    frame.message,
                    MessageV1::Control(ControlV1::ValidateScope { .. })
                ) {
                    if let Some((access, access_deadline)) = delayed_access.take() {
                        if write_frame(&mut to_child, access, access_deadline)
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
                if matches!(
                    frame.message,
                    MessageV1::Control(ControlV1::CheckScope { .. })
                ) {
                    tokio::time::sleep(observe.scope_delay).await;
                }
                if write_frame(&mut to_child, frame, deadline).await.is_err() {
                    break;
                }
            }
        });
        let pause = self.clone();
        tokio::spawn(async move {
            let mut held = false;
            loop {
                let Ok(frame) = read_frame(&mut from_child, Instant::now() + REQUEST_BUDGET).await
                else {
                    break;
                };
                let deadline = Instant::now() + Duration::from_millis(frame.remaining_ms);
                let boundary = matches!(frame.message, MessageV1::Ack(ControlAckV1::Committed))
                    && pause.after_commit
                    || matches!(frame.message, MessageV1::Ack(ControlAckV1::Prepared { .. }))
                        && !pause.after_commit;
                if boundary && !held && !pause.delay_access && pause.scope_delay.is_zero() {
                    held = true;
                    pause.entered.notify_one();
                    pause.release.notified().await;
                }
                if write_frame(&mut to_owner, frame, deadline).await.is_err() {
                    break;
                }
            }
        });
        (owner, child)
    }
}

#[tokio::test]
async fn logout_at_prepared_or_committed_ack_prevents_final_grant() {
    for after_commit in [false, true] {
        let (api, _, server) = logout_panel().await;
        let pause = Arc::new(AdmissionPause {
            after_commit,
            delay_access: false,
            scope_delay: Duration::ZERO,
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
            grants: AtomicUsize::new(0),
        });
        let fixture = Fixture::with_pause(api, true, None, Some(pause.clone()));
        let owner = fixture.parent.clone();
        let broker = fixture.broker.clone();
        let admission = tokio::spawn(async move { owner.admit_empty_current(&broker).await });
        tokio::time::timeout(Duration::from_secs(1), pause.entered.notified())
            .await
            .unwrap();
        let broker = fixture.broker.clone();
        let logout = tokio::spawn(async move { broker.logout().await });
        tokio::time::timeout(Duration::from_secs(1), async {
            while fixture.auth.load().unwrap().unwrap().auth_epoch == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        pause.release.notify_one();
        assert!(admission.await.unwrap().is_err());
        logout.await.unwrap().unwrap();
        assert_eq!(pause.grants.load(Ordering::SeqCst), 0);
        assert_eq!(
            fixture
                .record
                .operational()
                .load()
                .unwrap()
                .unwrap()
                .auth_scope
                .is_some(),
            after_commit
        );
        server.abort();
    }
}

struct Recover(AtomicUsize);

#[tokio::test]
async fn readmission_survives_same_scope_refresh_after_scope_check() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let router = axum::Router::new().route(
        "/api/client/v1/auth/refresh-recoverable",
        axum::routing::post(|| async {
            axum::Json(serde_json::json!({
                "api_version":"1", "request_id":"synthetic", "token_type":"Bearer",
                "access_token":"recovered-access", "access_expires_in":900,
                "refresh_token":"recovered-refresh", "refresh_expires_in":3600,
                "access":{"state":"active","can_login":true,"can_connect":true,"expires_at":null},
                "device":{"id":"device","name":"synthetic","platform":"macos",
                    "container_version":"0.2.16","runtime_version":"0.2.16",
                    "runtime_contract_version":1,"runtime_slot":"stable","session_generation":1}
            }))
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let fixture = Fixture::new(api, true);
    let mut initial = fixture.auth.load().unwrap().unwrap();
    initial.broker.as_mut().unwrap().confirmed_device_id = Some("device".into());
    fixture.auth.save(&initial).unwrap();
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    let old = fixture.client.access(None).await.unwrap();
    let finishes = AtomicUsize::new(0);
    let ready = fixture.parent.admit_current_after(
        &fixture.broker,
        Instant::now() + REQUEST_BUDGET,
        || {
            finishes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    );
    tokio::pin!(ready);
    // Capture token A and reach the real CheckScope wait. Do not poll Ready
    // again until a concurrent access request has completed its HTTP refresh.
    poll_pending(ready.as_mut()).await;
    let refreshed = fixture.client.access(Some(&old)).await.unwrap();
    assert_eq!(refreshed.access_token(), "recovered-access");
    assert_eq!(refreshed.auth_epoch(), old.auth_epoch());
    assert_eq!(refreshed.family(), old.family());
    assert_eq!(refreshed.identity(), old.identity());
    let result = ready.await;
    server.abort();
    assert_eq!(
        result,
        Ok(()),
        "same-scope token rotation is not cancellation"
    );
    assert_eq!(finishes.load(Ordering::SeqCst), 1);
    assert!(
        matches!(
            fixture.broker.with_current_access(&old, || Ok(())).await,
            Err(crate::BrokerError::Cancelled)
        ),
        "token-bearing operations must still reject the old token snapshot"
    );
    assert_eq!(fixture.client.access(None).await.unwrap(), refreshed);
    assert!(fixture.client.check_start_barrier().is_ok());
}

#[tokio::test]
async fn readmission_rejects_changed_authority_after_scope_check() {
    for change in [
        "epoch",
        "family",
        "generation",
        "slot",
        "logout",
        "unknown",
        "missing_token",
    ] {
        let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), true);
        fixture
            .parent
            .admit_empty_current(&fixture.broker)
            .await
            .unwrap();
        let finishes = AtomicUsize::new(0);
        let ready = fixture.parent.admit_current_after(
            &fixture.broker,
            Instant::now() + REQUEST_BUDGET,
            || {
                finishes.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        );
        tokio::pin!(ready);
        poll_pending(ready.as_mut()).await;
        // Round trip ensures the child's prior scope ACK was emitted. Change
        // durable owner authority before the final owner-side validation.
        fixture.client.access(None).await.unwrap();
        let mut auth = fixture.auth.load().unwrap().unwrap();
        match change {
            "epoch" => auth.auth_epoch += 1,
            "family" => auth.broker.as_mut().unwrap().family = "replacement-family".into(),
            "generation" => {
                auth.confirmed_identity.as_mut().unwrap().session_generation = Some(2);
                auth.session_generation = Some(2);
            }
            "slot" => auth.confirmed_identity.as_mut().unwrap().slot = RuntimeSlot::Latest,
            "logout" => auth.logout_state = LogoutState::LoggedOut,
            "unknown" => auth.broker.as_mut().unwrap().authentication_outcome_unknown = true,
            "missing_token" => auth.access_token = None,
            _ => unreachable!(),
        }
        fixture.auth.save(&auth).unwrap();
        assert!(
            ready.await.is_err(),
            "must reject changed authority: {change}"
        );
        assert_eq!(finishes.load(Ordering::SeqCst), 0, "{change}");
    }
}

#[tokio::test]
async fn private_access_waits_for_live_refresh_without_false_recovery() {
    for stale_request in [false, true] {
        private_access_during_refresh(stale_request, None).await;
    }
}

#[tokio::test]
async fn private_access_preserves_recovery_after_failed_refresh() {
    for body in [
        r#"{"request_id":"synthetic","code":"refresh_rate_limited","message":"synthetic"}"#,
        "Too many requests",
    ] {
        private_access_during_refresh(false, Some(body)).await;
    }
}

#[tokio::test]
async fn private_access_honors_retry_after_when_error_body_stalls() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let server = tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let observed = observed.clone();
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut chunk = [0; 1024];
                loop {
                    let read = socket.read(&mut chunk).await.unwrap();
                    assert!(read > 0);
                    request.extend_from_slice(&chunk[..read]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                assert!(request.starts_with(b"POST /api/client/v1/auth/refresh-recoverable "));
                let attempt = observed.fetch_add(1, Ordering::SeqCst);
                if attempt == 0 {
                    // Send complete headers followed by an incomplete body.
                    socket
                        .write_all(
                            concat!(
                                "HTTP/1.1 429 Too Many Requests\r\n",
                                "Retry-After: 30\r\n",
                                "Content-Type: application/json\r\n",
                                "Content-Length: 100\r\n\r\n{",
                            )
                            .as_bytes(),
                        )
                        .await
                        .unwrap();
                    std::future::pending::<()>().await;
                } else {
                    socket.write_all(b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 30\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
                }
            });
        }
    });
    let fixture = Fixture::new(api, true);
    let mut initial = fixture.auth.load().unwrap().unwrap();
    initial.broker.as_mut().unwrap().confirmed_device_id = Some("device".into());
    fixture.auth.save(&initial).unwrap();
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    let old = fixture.client.access(None).await.unwrap();
    let result = fixture
        .client
        .request(
            AuthRequestV1::AccessToken {
                stamp: Some(crate::ScopeStamp::from_access(&old)),
                stale: Some(old),
            },
            Instant::now() + AUTH_REPLY_MARGIN + Duration::from_secs(2),
        )
        .await;
    assert!(
        matches!(result, Err(PrivateError::RefreshPending)),
        "{result:?}"
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(matches!(
        fixture.client.access(None).await,
        Err(nelomai_client_core::CoreError::AuthRefreshPending)
    ));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "Retry-After was already sent in complete response headers"
    );
    server.abort();
}

async fn private_access_during_refresh(stale_request: bool, rate_limit_body: Option<&'static str>) {
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let calls = Arc::new(AtomicUsize::new(0));
    let incoming = entered.clone();
    let released = release.clone();
    let observed = calls.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let router = axum::Router::new().route("/api/client/v1/auth/refresh-recoverable", axum::routing::post(move || {
        let incoming = incoming.clone();
        let released = released.clone();
        let observed = observed.clone();
        async move {
            use axum::response::IntoResponse;
            observed.fetch_add(1, Ordering::SeqCst);
            incoming.notify_one();
            released.notified().await;
            if let Some(body) = rate_limit_body {
                (
                    axum::http::StatusCode::TOO_MANY_REQUESTS,
                    [("retry-after", "30")],
                    body,
                )
                    .into_response()
            } else {
                axum::Json(serde_json::json!({
                    "api_version":"1", "request_id":"synthetic", "token_type":"Bearer",
                    "access_token":"recovered-access", "access_expires_in":900,
                    "refresh_token":"recovered-refresh", "refresh_expires_in":3600,
                    "access":{"state":"active","can_login":true,"can_connect":true,"expires_at":null},
                    "device":{"id":"device","name":"synthetic","platform":"macos",
                        "container_version":"0.2.16","runtime_version":"0.2.16",
                        "runtime_contract_version":1,"runtime_slot":"stable","session_generation":1}
                })).into_response()
            }
        }
    }));
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let fixture = Fixture::new(api, true);
    let mut initial = fixture.auth.load().unwrap().unwrap();
    initial.broker.as_mut().unwrap().confirmed_device_id = Some("device".into());
    fixture.auth.save(&initial).unwrap();
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    let old = fixture.client.access(None).await.unwrap();
    let client = fixture.client.clone();
    let stale = old.clone();
    let refresh = tokio::spawn(async move { client.access(Some(&stale)).await });
    tokio::time::timeout(Duration::from_secs(1), entered.notified())
        .await
        .unwrap();
    let mut waiting = Box::pin(fixture.client.access(stale_request.then_some(&old)));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut waiting)
            .await
            .is_err(),
        "live refresh must be awaited, not reported as broken authorization"
    );
    release.notify_one();
    let refreshed = refresh.await.unwrap();
    let result = waiting.await;
    if rate_limit_body.is_some() {
        use nelomai_client_core::CoreError::AuthRefreshPending;
        assert!(matches!(refreshed, Err(AuthRefreshPending)));
        assert!(matches!(result, Err(AuthRefreshPending)));
        // Let the initial local cooldown elapse. The panel's longer delay
        // must still prevent the next access check from issuing any HTTP.
        tokio::time::sleep(Duration::from_secs(2)).await;
        let retry = tokio::time::timeout(Duration::from_secs(1), fixture.client.access(None)).await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "Retry-After must prevent repeat HTTP"
        );
        assert!(matches!(retry, Ok(Err(AuthRefreshPending))), "{retry:?}");
        assert!(fixture
            .auth
            .load()
            .unwrap()
            .unwrap()
            .broker
            .unwrap()
            .pending_request
            .is_some());
    } else {
        let refreshed = refreshed.unwrap();
        assert_eq!(result.unwrap(), refreshed);
        assert_eq!(refreshed.access_token(), "recovered-access");
        assert_eq!(refreshed.identity(), old.identity());
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "never rotate the same refresh proof twice"
    );
    server.abort();
}

fn recovered_response() -> nelomai_client_api::TokenResponse {
    serde_json::from_value(recovered_response_json()).unwrap()
}

fn recovered_response_json() -> serde_json::Value {
    serde_json::json!({"api_version":"1","request_id":"synthetic","token_type":"Bearer","access_token":"recovered-access","access_expires_in":900,"refresh_token":"recovered-refresh","refresh_expires_in":3600,"access":{"state":"active","can_login":true,"can_connect":true,"expires_at":null},"device":{"id":"device","name":"synthetic","platform":"macos","container_version":"0.2.16","runtime_version":"0.2.16","runtime_contract_version":1,"runtime_slot":"stable","session_generation":1}})
}
#[async_trait::async_trait]
impl PrivateBackgroundDispatcher for Recover {
    async fn prepare_revocation(&self, _: u64) -> Result<(), crate::BrokerError> {
        Ok(())
    }
    async fn dispatch(
        &self,
        _: crate::NativeAuthRequest,
        action: BackgroundAction,
    ) -> Result<Option<nelomai_client_api::TokenResponse>, crate::NativeAuthFailure> {
        assert!(matches!(action, BackgroundAction::Recover));
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(Some(recovered_response()))
    }
}

#[tokio::test]
async fn closed_restart_recovers_only_matching_persisted_scope_after_lost_refresh() {
    for persisted_scope in ["matching", "missing", "foreign"] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let router = axum::Router::new().route(
            "/api/client/v1/auth/refresh",
            axum::routing::post(|| async { axum::http::StatusCode::INTERNAL_SERVER_ERROR }),
        );
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let native = Arc::new(Recover(AtomicUsize::new(0)));
        let fixture = Fixture::with_background(api.clone(), true, Some(native.clone()));
        let mut initial = fixture.auth.load().unwrap().unwrap();
        initial.broker.as_mut().unwrap().confirmed_device_id = Some("device".into());
        fixture.auth.save(&initial).unwrap();
        let access = fixture.broker.access_token(None).await.unwrap();
        if persisted_scope != "missing" {
            let mut scope = transport::scope(&access);
            if persisted_scope == "foreign" {
                scope.family = "another-persisted-family".into();
            }
            fixture.record.bind_empty_scope(&scope).unwrap();
        }
        assert!(fixture.child.check(&transport::scope(&access)).is_err());
        assert!(fixture.broker.access_token(Some(&access)).await.is_err());
        let failed = fixture.auth.load().unwrap().unwrap();
        assert_eq!(
            failed
                .broker
                .as_ref()
                .unwrap()
                .pending_request
                .as_ref()
                .unwrap()
                .kind,
            BrokerRequestKind::Refresh
        );
        let retained_runtime = fixture.record.operational().load().unwrap();
        // Copy the actual encoded protected records, then destroy the first
        // owner, child, transport, gates and runtime record owner completely.
        let auth_bytes = fixture.auth_backend.load_record().unwrap();
        let runtime_bytes = fixture.runtime_backend.load_record().unwrap();
        let old_owner = Arc::downgrade(&fixture.parent);
        let old_broker = Arc::downgrade(&fixture.broker);
        drop(fixture);
        tokio::time::timeout(Duration::from_secs(1), async {
            while old_owner.upgrade().is_some() || old_broker.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("old owner and broker must actually terminate before reconstruction");
        let fixture = Fixture::from_records(
            tempfile::tempdir().unwrap(),
            api,
            Record(Arc::new(Mutex::new(auth_bytes))),
            Record(Arc::new(Mutex::new(runtime_bytes))),
            Some(native.clone()),
            None,
        );
        assert_eq!(fixture.auth.load().unwrap(), Some(failed.clone()));
        assert_eq!(
            fixture.record.operational().load().unwrap(),
            retained_runtime
        );
        assert!(
            fixture.child.check(&transport::scope(&access)).is_err(),
            "fresh child admission starts CLOSED"
        );
        assert_eq!(
            fixture.client.state().await.unwrap(),
            RuntimeAuthState::RecoveryRequired
        );
        let result = fixture.client.background(BackgroundAction::Recover).await;
        if persisted_scope == "matching" {
            assert!(
                matches!(result, Ok(AuthResponseV1::Access { .. })),
                "known persisted scope must recover with initial CLOSED latch: {result:?}"
            );
            assert_eq!(
                fixture.client.access(None).await.unwrap().access_token(),
                "recovered-access"
            );
            assert_eq!(native.0.load(Ordering::SeqCst), 1);
        } else {
            assert!(result.is_err());
            assert_eq!(native.0.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.auth.load().unwrap(), Some(failed));
            assert_eq!(
                fixture.record.operational().load().unwrap(),
                retained_runtime
            );
            assert!(fixture.child.check(&transport::scope(&access)).is_err());
        }
        server.abort();
    }
}

#[tokio::test]
async fn interrupted_native_ticket_replays_before_runtime_transition() {
    interrupted_source_refresh_replays_before_runtime_transition(false).await;
}

#[tokio::test]
async fn interrupted_legacy_refresh_alone_replays_before_runtime_transition() {
    interrupted_source_refresh_replays_before_runtime_transition(true).await;
}

async fn interrupted_source_refresh_replays_before_runtime_transition(legacy_only: bool) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let requests = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
    let observed = requests.clone();
    let router = axum::Router::new().route(
        "/api/client/v1/auth/refresh-recoverable/runtime-switch",
        axum::routing::post(move |axum::Json(request): axum::Json<serde_json::Value>| {
            let mut calls = observed.lock().unwrap();
            calls.push(request);
            let status = if calls.len() == 1 {
                axum::http::StatusCode::SERVICE_UNAVAILABLE
            } else {
                axum::http::StatusCode::OK
            };
            async move { (status, axum::Json(recovered_response_json())) }
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let fixture = Fixture::new(api.clone(), true);
    let store = fixture.auth.clone();
    let mut auth = store.load().unwrap().unwrap();
    let meta = auth.broker.as_mut().unwrap();
    meta.confirmed_device_id = Some("device".into());
    if legacy_only {
        meta.next_attempt += 1;
        meta.pending_request = Some(BrokerRequestV1 {
            kind: BrokerRequestKind::Refresh,
            operation_id: uuid::Uuid::new_v4().to_string(),
            attempt: meta.next_attempt,
            auth_epoch: auth.auth_epoch,
            source_identity: auth.confirmed_identity.clone(),
            source_device_id: meta.confirmed_device_id.clone(),
            prior_login_outcome_unknown: false,
            resume: None,
            refresh: None,
        });
    }
    store.save(&auth).unwrap();
    let native_ticket = if legacy_only {
        None
    } else {
        Some(fixture.broker.begin_background_recovery().await.unwrap())
    };
    let stop = fixture.parent.clone();
    drop(fixture);
    let native = Recover(AtomicUsize::new(0));
    let deadline = || Instant::now() + REQUEST_BUDGET;
    let reopened = AuthBroker::new(api.clone(), store.clone(), stop.clone()).unwrap();
    assert!(matches!(
        reopened
            .recover_interrupted_native_auth(&native, deadline())
            .await,
        Err(crate::BrokerError::RefreshPending)
    ));
    let saved = store.load().unwrap().unwrap().broker.unwrap();
    let ticket = saved.pending_recovery.unwrap();
    if let Some(native_ticket) = native_ticket {
        assert_eq!(ticket, native_ticket);
    }
    assert_eq!(saved.pending_request.is_some(), legacy_only);
    assert!(reopened.transition_source().await.is_err());
    drop(reopened);

    let reopened = AuthBroker::new(api, store.clone(), stop).unwrap();
    reopened
        .recover_interrupted_native_auth(&native, deadline())
        .await
        .unwrap();
    let source = reopened.transition_source().await.unwrap();
    assert_eq!(source.identity(), Some(&ticket.identity));
    assert_eq!(source.family(), ticket.family);
    assert_eq!(source.device_id(), "device");
    assert!(matches!(
        reopened
            .accept_background_recovery(&ticket, recovered_response())
            .await,
        Err(crate::BrokerError::Cancelled)
    ));
    reopened
        .recover_interrupted_native_auth(&native, deadline())
        .await
        .unwrap();
    assert_eq!(native.0.load(Ordering::SeqCst), 0);
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0], requests[1]);
    assert_eq!(requests[0]["operation_id"], ticket.operation_id);
    assert_eq!(requests[0]["device_id"], "device");
    assert_eq!(
        requests[0]["mode"],
        if legacy_only {
            "recover_legacy_pending"
        } else {
            "refresh"
        }
    );
    let mut identity = serde_json::to_value(&ticket.identity).unwrap();
    identity["runtime_slot"] = identity.as_object_mut().unwrap().remove("slot").unwrap();
    assert_eq!(requests[0]["source_identity"], identity);
    let saved = store.load().unwrap().unwrap().broker.unwrap();
    assert!(saved.pending_recovery.is_none() && saved.pending_request.is_none());
    server.abort();
}

#[tokio::test]
async fn interrupted_native_recovery_advances_expired_refresh_replay() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let requests = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
    let observed = requests.clone();
    let router = axum::Router::new().route(
        "/api/client/v1/auth/refresh-recoverable/runtime-switch",
        axum::routing::post(move |axum::Json(request): axum::Json<serde_json::Value>| {
            let mut calls = observed.lock().unwrap();
            calls.push(request);
            let mut response = recovered_response_json();
            if calls.len() == 1 {
                response["access_expires_in"] = 0.into();
            } else {
                response["access_token"] = "fresh-access".into();
            }
            async move { axum::Json(response) }
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let fixture = Fixture::new(api, true);
    let mut auth = fixture.auth.load().unwrap().unwrap();
    auth.broker.as_mut().unwrap().confirmed_device_id = Some("device".into());
    fixture.auth.save(&auth).unwrap();
    let original = fixture.broker.begin_background_recovery().await.unwrap();
    let native = Recover(AtomicUsize::new(0));
    let run = || {
        fixture
            .broker
            .recover_interrupted_native_auth(&native, Instant::now() + REQUEST_BUDGET)
    };
    assert!(matches!(
        run().await,
        Err(crate::BrokerError::RefreshPending)
    ));
    assert!(fixture.broker.transition_source().await.is_err());
    run().await.unwrap();
    assert_eq!(
        fixture
            .broker
            .access_token(None)
            .await
            .unwrap()
            .access_token(),
        "fresh-access"
    );
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0]["operation_id"], original.operation_id);
    assert_ne!(requests[1]["operation_id"], requests[0]["operation_id"]);
    assert_eq!(requests[1]["refresh_token"], "recovered-refresh");
    assert_eq!(native.0.load(Ordering::SeqCst), 0);
    server.abort();
}

#[tokio::test]
async fn interrupted_native_recovery_uses_fresh_attempt_after_rejected_old_refresh() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let requests = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
    let observed = requests.clone();
    let router = axum::Router::new().route(
        "/api/client/v1/auth/refresh-recoverable/runtime-switch",
        axum::routing::post(move |axum::Json(request): axum::Json<serde_json::Value>| {
            let mut calls = observed.lock().unwrap();
            calls.push(request);
            let (status, response) = match calls.len() {
                1 => (
                    axum::http::StatusCode::UNAUTHORIZED,
                    serde_json::json!({
                        "request_id": "synthetic", "code": "invalid_refresh_recovery", "message": "rejected"
                    }),
                ),
                2 => (axum::http::StatusCode::SERVICE_UNAVAILABLE, serde_json::json!({})),
                _ => {
                    let mut protected = recovered_response_json();
                    protected["access_token"] = "protected-access".into();
                    (axum::http::StatusCode::OK, protected)
                }
            };
            async move { (status, axum::Json(response)) }
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let fixture = Fixture::new(api.clone(), true);
    let store = fixture.auth.clone();
    let mut auth = store.load().unwrap().unwrap();
    auth.broker.as_mut().unwrap().confirmed_device_id = Some("device".into());
    store.save(&auth).unwrap();
    let original = fixture.broker.begin_background_recovery().await.unwrap();
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let native = HeldNative {
        request: Mutex::new(None),
        response: tokio::sync::Mutex::new(Some(receiver)),
    };

    let recovery = fixture
        .broker
        .recover_interrupted_native_auth(&native, Instant::now() + REQUEST_BUDGET);
    let late_reply = async {
        tokio::time::timeout(REQUEST_BUDGET, async {
            while native.request.lock().unwrap().is_none() {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("native recovery was not dispatched");
        {
            let held = native.request.lock().unwrap();
            let new = &held.as_ref().unwrap().ticket;
            assert!(new.attempt > original.attempt);
            assert_eq!(new.identity, original.identity);
            assert_eq!(new.device_id, original.device_id);
            assert_eq!(new.auth_epoch, original.auth_epoch);
        }
        assert!(matches!(
            fixture
                .broker
                .accept_background_recovery(&original, recovered_response())
                .await,
            Err(crate::BrokerError::Cancelled)
        ));
        assert!(sender.send(recovered_response()).is_ok());
    };
    let (result, ()) = tokio::join!(recovery, late_reply);
    assert!(matches!(result, Err(crate::BrokerError::RefreshPending)));
    assert!(fixture.broker.transition_source().await.is_err());
    let stop = fixture.parent.clone();
    drop(fixture);
    let dormant_native = Recover(AtomicUsize::new(0));
    let reopened = AuthBroker::new(api, store, stop).unwrap();
    reopened
        .recover_interrupted_native_auth(&dormant_native, Instant::now() + REQUEST_BUDGET)
        .await
        .unwrap();
    let source = reopened.transition_source().await.unwrap();
    assert_eq!(source.identity(), Some(&original.identity));
    assert_eq!(
        reopened.access_token(None).await.unwrap().access_token(),
        "protected-access"
    );
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0]["operation_id"], original.operation_id);
    assert_ne!(requests[1]["operation_id"], requests[0]["operation_id"]);
    assert_eq!(requests[1]["refresh_token"], "recovered-refresh");
    assert_eq!(requests[2], requests[1]);
    assert_eq!(dormant_native.0.load(Ordering::SeqCst), 0);
    server.abort();
}

#[tokio::test]
async fn interrupted_native_recovery_does_not_use_unfenced_panel_route() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let old_route_calls = calls.clone();
    let router = axum::Router::new().route(
        "/api/client/v1/auth/refresh-recoverable",
        axum::routing::post(move || {
            old_route_calls.fetch_add(1, Ordering::SeqCst);
            async { axum::Json(recovered_response_json()) }
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let fixture = Fixture::new(api, true);
    let mut auth = fixture.auth.load().unwrap().unwrap();
    auth.broker.as_mut().unwrap().confirmed_device_id = Some("device".into());
    fixture.auth.save(&auth).unwrap();
    let pending = fixture.broker.begin_background_recovery().await.unwrap();
    let native = Recover(AtomicUsize::new(0));
    assert!(matches!(
        fixture
            .broker
            .recover_interrupted_native_auth(&native, Instant::now() + REQUEST_BUDGET)
            .await,
        Err(crate::BrokerError::RefreshPending)
    ));
    assert!(fixture.broker.transition_source().await.is_err());
    assert_eq!(
        fixture
            .auth
            .load()
            .unwrap()
            .unwrap()
            .broker
            .unwrap()
            .pending_recovery,
        Some(pending),
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(native.0.load(Ordering::SeqCst), 0);
    server.abort();
}

fn latest_response() -> nelomai_client_api::TokenResponse {
    let mut response = recovered_response_json();
    response["device"]["runtime_slot"] = "latest".into();
    response["device"]["platform"] = "android".into();
    serde_json::from_value(response).unwrap()
}

async fn latest_recovery_panel(
    refusals: &'static [u16],
) -> (
    ClientApi,
    Arc<Mutex<Vec<serde_json::Value>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let observed = requests.clone();
    let router = axum::Router::new().route(
        "/api/client/v1/auth/refresh-recoverable/runtime-switch",
        axum::routing::post(move |axum::Json(request): axum::Json<serde_json::Value>| {
            let mut calls = observed.lock().unwrap();
            calls.push(request);
            let result = if let Some(&status) = refusals.get(calls.len() - 1) {
                let code = match status {
                    403 => "app_access_unavailable",
                    401 => "invalid_refresh_recovery",
                    _ => unreachable!(),
                };
                (
                    axum::http::StatusCode::from_u16(status).unwrap(),
                    serde_json::json!({
                        "request_id":"synthetic","code":code,"message":"rejected"
                    }),
                )
            } else {
                let mut response = recovered_response_json();
                response["device"]["runtime_slot"] = "latest".into();
                response["device"]["platform"] = "android".into();
                response["access_token"] = "confirmed-access".into();
                (axum::http::StatusCode::OK, response)
            };
            async move { (result.0, axum::Json(result.1)) }
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (api, requests, server)
}

#[tokio::test]
async fn interrupted_latest_provision_without_native_credential_recovers_on_restart() {
    let (api, requests, server) = latest_recovery_panel(&[]).await;
    let initial = Fixture::new(api.clone(), true);
    let restart = || {
        Fixture::from_records_with_commands(
            tempfile::tempdir().unwrap(),
            api.clone(),
            initial.auth_backend.clone(),
            initial.runtime_backend.clone(),
            Some(Arc::new(RefuseRecovery(false))),
            None,
            Some(Arc::new(LogoutReady::default())),
        )
    };
    let first = restart();
    let mut auth = first.auth.load().unwrap().unwrap();
    auth.broker.as_mut().unwrap().confirmed_device_id = Some("device".into());
    first.auth.save(&auth).unwrap();
    first
        .parent
        .admit_empty_current(&first.broker)
        .await
        .unwrap();
    let pending = {
        let mut provision = Box::pin(first.broker.native_auth(
            |_| Ok(()),
            |_| std::future::pending(),
            false,
        ));
        poll_pending(provision.as_mut()).await;
        first
            .auth
            .load()
            .unwrap()
            .unwrap()
            .broker
            .unwrap()
            .pending_recovery
            .unwrap()
    };
    drop(first);
    let second = restart();
    second
        .client
        .background(BackgroundAction::Recover)
        .await
        .unwrap();
    assert_eq!(
        second.client.access(None).await.unwrap().access_token(),
        "confirmed-access"
    );
    // The panel fences a late native Recover for this generation. If a
    // subsequent ordinary Refresh loses its reply, NotIssued must still
    // leave an idempotent route to resolve the interrupted Refresh.
    let mut auth = second.auth.load().unwrap().unwrap();
    let meta = auth.broker.as_mut().unwrap();
    meta.next_attempt += 1;
    meta.pending_request = Some(BrokerRequestV1 {
        kind: BrokerRequestKind::Refresh,
        operation_id: uuid::Uuid::new_v4().to_string(),
        attempt: meta.next_attempt,
        auth_epoch: auth.auth_epoch,
        source_identity: auth.confirmed_identity.clone(),
        source_device_id: meta.confirmed_device_id.clone(),
        prior_login_outcome_unknown: false,
        resume: None,
        refresh: None,
    });
    second.auth.save(&auth).unwrap();
    drop(second);
    let third = restart();
    assert!(matches!(
        third.client.background(BackgroundAction::Recover).await,
        Err(PrivateError::Timeout)
    ));
    third
        .client
        .background(BackgroundAction::Recover)
        .await
        .unwrap();
    assert_eq!(
        third.client.access(None).await.unwrap().access_token(),
        "confirmed-access"
    );
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1]["mode"], "recover_legacy_pending");
    assert_eq!(requests[0]["operation_id"], pending.operation_id);
    server.abort();
}

#[tokio::test]
async fn stalled_latest_recovery_keeps_channel_and_fences_old_scope_for_retry() {
    struct StallOnce(AtomicUsize);
    #[async_trait::async_trait]
    impl PrivateBackgroundDispatcher for StallOnce {
        async fn prepare_revocation(&self, _: u64) -> Result<(), crate::BrokerError> {
            Ok(())
        }
        async fn dispatch(
            &self,
            _: crate::NativeAuthRequest,
            action: BackgroundAction,
        ) -> Result<Option<nelomai_client_api::TokenResponse>, crate::NativeAuthFailure> {
            assert!(matches!(action, BackgroundAction::Recover));
            match self.0.fetch_add(1, Ordering::SeqCst) {
                0 => std::future::pending().await,
                1 => Err(crate::NativeAuthFailure::NotIssued),
                2 => Err(crate::NativeAuthFailure::AccessUnavailable),
                _ => Ok(Some(latest_response())),
            }
        }
    }
    let (api, requests, server) = latest_recovery_panel(&[403, 401, 401, 401]).await;
    let initial = Fixture::new(api.clone(), true);
    let native = Arc::new(StallOnce(AtomicUsize::new(0)));
    let fixture = Fixture::from_records_with_commands(
        tempfile::tempdir().unwrap(),
        api,
        initial.auth_backend.clone(),
        initial.runtime_backend.clone(),
        Some(native.clone()),
        None,
        Some(Arc::new(LogoutReady::default())),
    );
    drop(initial);
    let mut auth = fixture.auth.load().unwrap().unwrap();
    auth.broker.as_mut().unwrap().confirmed_device_id = Some("device".into());
    fixture.auth.save(&auth).unwrap();
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    let original = fixture.client.access(None).await.unwrap();
    assert!(matches!(
        fixture.client.background(BackgroundAction::Recover).await,
        Err(PrivateError::Timeout)
    ));
    assert!(!fixture.client.is_channel_closed());
    assert!(fixture.child.check(&transport::scope(&original)).is_err());
    let saved = fixture.auth.load().unwrap().unwrap();
    let expired = saved.broker.unwrap().pending_recovery.unwrap();
    assert_eq!(saved.refresh_token, auth.refresh_token);

    // Refusal of a later attempt proves nothing about the first rotation.
    for expected in [
        PrivateError::AccessUnavailable,
        PrivateError::Timeout,
        PrivateError::AccessUnavailable,
    ] {
        let reply = fixture.client.background(BackgroundAction::Recover).await;
        assert!(fixture.child.check(&transport::scope(&original)).is_err());
        assert_eq!(reply.unwrap_err(), expected);
        let saved = fixture.auth.load().unwrap().unwrap();
        assert!(saved.broker.unwrap().pending_recovery.is_some());
        assert_eq!(saved.refresh_token, auth.refresh_token);
        assert!(fixture.broker.observe().await.unwrap().access.is_none());
    }

    fixture
        .client
        .background(BackgroundAction::Recover)
        .await
        .unwrap();
    assert_eq!(native.0.load(Ordering::SeqCst), 4);
    assert_eq!(requests.lock().unwrap().len(), 5);
    assert_eq!(
        requests.lock().unwrap()[0]["operation_id"],
        expired.operation_id
    );
    server.abort();
    assert!(fixture
        .broker
        .accept_background_recovery(&expired, latest_response())
        .await
        .is_err());
    assert_eq!(
        fixture.client.access(None).await.unwrap().access_token(),
        "confirmed-access"
    );
    assert!(fixture
        .auth
        .load()
        .unwrap()
        .unwrap()
        .broker
        .unwrap()
        .pending_recovery
        .is_none());
}

struct TemporaryRecovery;
#[async_trait::async_trait]
impl PrivateBackgroundDispatcher for TemporaryRecovery {
    async fn prepare_revocation(&self, _: u64) -> Result<(), crate::BrokerError> {
        Ok(())
    }
    async fn dispatch(
        &self,
        _: crate::NativeAuthRequest,
        action: BackgroundAction,
    ) -> Result<Option<nelomai_client_api::TokenResponse>, crate::NativeAuthFailure> {
        assert!(matches!(action, BackgroundAction::Recover));
        Err(crate::NativeAuthFailure::TemporarilyUnavailable)
    }
}

#[tokio::test]
async fn temporary_native_recovery_preserves_private_channel_and_uncertain_auth_fence() {
    let fixture = Fixture::with_background(
        ClientApi::new("http://127.0.0.1:9").unwrap(),
        true,
        Some(Arc::new(TemporaryRecovery)),
    );
    let mut auth = fixture.auth.load().unwrap().unwrap();
    auth.broker.as_mut().unwrap().confirmed_device_id = Some("synthetic-device".into());
    fixture.auth.save(&auth).unwrap();
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    let original = fixture.client.access(None).await.unwrap();
    for _ in 0..2 {
        assert!(matches!(
            fixture.client.background(BackgroundAction::Recover).await,
            Err(PrivateError::Timeout)
        ));
        assert!(!fixture.client.is_channel_closed());
        assert!(fixture.child.check(&transport::scope(&original)).is_err());
        assert!(fixture
            .auth
            .load()
            .unwrap()
            .unwrap()
            .broker
            .unwrap()
            .pending_recovery
            .is_some());
        assert_eq!(
            fixture.auth.load().unwrap().unwrap().refresh_token,
            auth.refresh_token
        );
    }
}

struct Provision(AtomicUsize, AtomicUsize);

struct RefuseRecovery(bool);
#[async_trait::async_trait]
impl PrivateBackgroundDispatcher for RefuseRecovery {
    async fn prepare_revocation(&self, _: u64) -> Result<(), crate::BrokerError> {
        Ok(())
    }
    async fn dispatch(
        &self,
        _: crate::NativeAuthRequest,
        action: BackgroundAction,
    ) -> Result<Option<nelomai_client_api::TokenResponse>, crate::NativeAuthFailure> {
        assert!(matches!(action, BackgroundAction::Recover));
        Err(if self.0 {
            crate::NativeAuthFailure::OutcomeUnknown
        } else {
            crate::NativeAuthFailure::NotIssued
        })
    }
}

#[tokio::test]
async fn refused_private_recovery_restores_only_known_current_admission_for_refresh_fallback() {
    for unknown in [false, true] {
        let fixture = Fixture::with_background(
            ClientApi::new("http://127.0.0.1:9").unwrap(),
            true,
            Some(Arc::new(RefuseRecovery(unknown))),
        );
        let mut auth = fixture.auth.load().unwrap().unwrap();
        auth.broker.as_mut().unwrap().confirmed_device_id = Some("synthetic-device".into());
        fixture.auth.save(&auth).unwrap();
        fixture
            .parent
            .admit_empty_current(&fixture.broker)
            .await
            .unwrap();
        let original = fixture.client.access(None).await.unwrap();
        assert!(fixture
            .client
            .background(BackgroundAction::Recover)
            .await
            .is_err());
        let fallback = fixture.client.access(None).await;
        if unknown {
            assert!(fallback.is_err());
            assert!(fixture.child.check(&transport::scope(&original)).is_err());
        } else {
            assert_eq!(fallback.unwrap(), original);
            fixture.child.check(&transport::scope(&original)).unwrap();
        }
        assert_eq!(
            fixture.auth.load().unwrap().unwrap().refresh_token,
            auth.refresh_token
        );
    }
}

#[async_trait::async_trait]
impl PrivateBackgroundDispatcher for Provision {
    async fn prepare_revocation(&self, _: u64) -> Result<(), crate::BrokerError> {
        self.1.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn dispatch(
        &self,
        request: crate::NativeAuthRequest,
        action: BackgroundAction,
    ) -> Result<Option<nelomai_client_api::TokenResponse>, crate::NativeAuthFailure> {
        assert!(matches!(action, BackgroundAction::Provision));
        assert_eq!(request.access.access_token(), "synthetic-access");
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(None)
    }
}
#[tokio::test]
async fn start_bootstrap_is_one_shot_scoped_and_expires_before_dispatch() {
    struct StartOwner(
        AtomicUsize,
        AtomicUsize,
        AtomicUsize,
        tokio::sync::Notify,
        tokio::sync::Notify,
    );
    #[async_trait::async_trait]
    impl PrivateBackgroundDispatcher for StartOwner {
        async fn prepare_revocation(&self, _: u64) -> Result<(), crate::BrokerError> {
            Ok(())
        }
        async fn start_route(&self) -> Option<std::num::NonZeroU64> {
            std::num::NonZeroU64::new(self.2.load(Ordering::SeqCst) as u64)
        }
        async fn read_start_bootstrap(
            &self,
            _: &AccessSnapshot,
            _: Instant,
        ) -> Option<nelomai_contracts::Bootstrap> {
            self.0.fetch_add(1, Ordering::SeqCst);
            let mut value: nelomai_contracts::Bootstrap = serde_json::from_str(include_str!(
                "../../../../contracts/fixtures/valid/bootstrap.json"
            ))
            .unwrap();
            value.device.id = "device".into();
            if self.2.load(Ordering::SeqCst) == 3 {
                value.request_id = "a".repeat(MAX_FRAME_BYTES);
            }
            if self.2.load(Ordering::SeqCst) == 4 {
                self.3.notify_one();
                self.4.notified().await;
            }
            Some(value)
        }
        async fn dispatch_observed_provision(
            &self,
            req: crate::NativeAuthRequest,
            _: Option<nelomai_contracts::ConnectionIntentCapability>,
        ) -> Result<Option<nelomai_client_api::TokenResponse>, crate::NativeAuthFailure> {
            assert_eq!(req.ticket.device_id.as_deref(), Some("device"));
            self.1.fetch_add(1, Ordering::SeqCst);
            Ok(None)
        }
        async fn dispatch(
            &self,
            _: crate::NativeAuthRequest,
            action: BackgroundAction,
        ) -> Result<Option<nelomai_client_api::TokenResponse>, crate::NativeAuthFailure> {
            assert!(matches!(action, BackgroundAction::Provision));
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(None)
        }
    }
    let native = Arc::new(StartOwner(
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(1),
        tokio::sync::Notify::new(),
        tokio::sync::Notify::new(),
    ));
    let fixture = Fixture::with_background(
        ClientApi::new("http://127.0.0.1:9").unwrap(),
        true,
        Some(native.clone()),
    );
    let mut auth = fixture.auth.load().unwrap().unwrap();
    auth.broker.as_mut().unwrap().confirmed_device_id = Some("device".into());
    fixture.auth.save(&auth).unwrap();
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    let access = fixture.client.access(None).await.unwrap();
    let read = || async {
        fixture
            .client
            .start_bootstrap(&access)
            .await
            .unwrap()
            .unwrap()
    };
    let snapshot = read().await;
    let action = BackgroundAction::provision_start(&snapshot.request_id);
    fixture.client.background(action).await.unwrap();
    assert_eq!(native.0.load(Ordering::SeqCst), 1);
    assert_eq!(native.1.load(Ordering::SeqCst), 1);
    fixture.client.background(action).await.unwrap();
    read().await;
    fixture
        .client
        .background(BackgroundAction::provision_start("another"))
        .await
        .unwrap();
    read().await;
    native.2.store(2, Ordering::SeqCst);
    fixture.client.background(action).await.unwrap();
    // Pin both ends of a real IPC exchange to the exact expiry boundary.
    // Yield while the socket is idle so Tokio cannot auto-advance the clock.
    tokio::time::pause();
    let ticker = tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    });
    read().await;
    tokio::time::advance(Duration::from_millis(1999)).await;
    fixture.client.background(action).await.unwrap();
    assert_eq!(native.1.load(Ordering::SeqCst), 2);
    read().await;
    tokio::time::advance(Duration::from_secs(2)).await;
    fixture.client.background(action).await.unwrap();
    ticker.abort();
    tokio::time::resume();
    assert_eq!(native.0.load(Ordering::SeqCst), 9);
    assert_eq!(native.1.load(Ordering::SeqCst), 2);
    // An oversized optional response must not close the channel or leave
    // evidence in place from an earlier request.
    read().await;
    native.2.store(3, Ordering::SeqCst);
    assert!(fixture
        .client
        .start_bootstrap(&access)
        .await
        .unwrap()
        .is_none());
    native.2.store(2, Ordering::SeqCst);
    fixture.client.background(action).await.unwrap();
    for change_device in [false, true] {
        let current = fixture.client.access(None).await.unwrap();
        assert!(fixture
            .client
            .start_bootstrap(&current)
            .await
            .unwrap()
            .is_some());
        let mut updated = fixture.auth.load().unwrap().unwrap();
        if change_device {
            updated.broker.as_mut().unwrap().confirmed_device_id = Some("different".into());
        } else {
            updated.access_token = Some("refreshed-same-scope".into());
        }
        fixture.auth.save(&updated).unwrap();
        fixture.client.background(action).await.unwrap();
    }
    assert_eq!(native.0.load(Ordering::SeqCst), 16);
    assert_eq!(native.1.load(Ordering::SeqCst), 2);
    // Race a completed same-scope refresh and then a change of epoch against
    // the in-flight owner read. Neither may publish the old observation.
    native.2.store(4, Ordering::SeqCst);
    for changed_scope in [false, true] {
        let current = fixture.client.access(None).await.unwrap();
        let change = async {
            native.3.notified().await;
            let mut updated = fixture.auth.load().unwrap().unwrap();
            if changed_scope {
                updated.auth_epoch += 1;
            } else {
                updated.access_token = Some("rotated-during-read".into());
            }
            fixture.auth.save(&updated).unwrap();
            native.4.notify_one();
        };
        let (reply, ()) = tokio::join!(fixture.client.start_bootstrap(&current), change);
        if changed_scope {
            assert!(reply.is_err());
        } else {
            assert!(matches!(reply, Ok(None)));
            fixture.client.background(action).await.unwrap();
            assert_eq!(native.1.load(Ordering::SeqCst), 2);
        }
    }
}

#[tokio::test]
async fn background_action_stays_owner_side_and_stale_action_never_dispatches() {
    let (api, _, server) = logout_panel().await;
    let native = Arc::new(Provision(AtomicUsize::new(0), AtomicUsize::new(0)));
    let fixture = Fixture::with_background(api, true, Some(native.clone()));
    // Known device ID is owner migration/enrollment input, never runtime JSON.
    let mut initial = fixture.auth.load().unwrap().unwrap();
    initial.broker.as_mut().unwrap().confirmed_device_id = Some("device".into());
    fixture.auth.save(&initial).unwrap();
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    fixture.client.state().await.unwrap();
    fixture
        .client
        .background(BackgroundAction::Provision)
        .await
        .unwrap();
    assert_eq!(native.0.load(Ordering::SeqCst), 1);
    assert!(fixture
        .auth
        .load()
        .unwrap()
        .unwrap()
        .broker
        .unwrap()
        .pending_recovery
        .is_none());
    let (old_stamp, _) = fixture.broker.observe_stamped().await.unwrap();
    fixture.client.logout().await.unwrap();
    assert_eq!(
        native.1.load(Ordering::SeqCst),
        1,
        "remote owner must preserve native durable handoff before HTTP"
    );
    fixture.client.state().await.unwrap();
    assert!(fixture
        .client
        .request(
            AuthRequestV1::BackgroundCredential {
                stamp: Some(old_stamp),
                action: BackgroundAction::Provision
            },
            Instant::now() + REQUEST_BUDGET
        )
        .await
        .is_err());
    assert_eq!(native.0.load(Ordering::SeqCst), 1);
    server.abort();
}

struct HangFirstProvision {
    calls: AtomicUsize,
    first_expiry: Mutex<Option<u64>>,
}
#[async_trait::async_trait]
impl PrivateBackgroundDispatcher for HangFirstProvision {
    async fn prepare_revocation(&self, _: u64) -> Result<(), crate::BrokerError> {
        Ok(())
    }
    async fn dispatch(
        &self,
        request: crate::NativeAuthRequest,
        action: BackgroundAction,
    ) -> Result<Option<nelomai_client_api::TokenResponse>, crate::NativeAuthFailure> {
        assert!(matches!(action, BackgroundAction::Provision));
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            *self.first_expiry.lock().unwrap() = Some(request.expires_at_unix_ms);
            std::future::pending().await
        } else {
            Ok(None)
        }
    }
}

#[tokio::test]
async fn suspended_android_provision_retires_only_its_ticket_after_wire_expiry() {
    let native = Arc::new(HangFirstProvision {
        calls: AtomicUsize::new(0),
        first_expiry: Mutex::new(None),
    });
    let api = ClientApi::new("http://127.0.0.1:9").unwrap();
    let initial = Fixture::new(api.clone(), true);
    let fixture = Fixture::from_records_with_commands(
        tempfile::tempdir().unwrap(),
        api,
        initial.auth_backend.clone(),
        initial.runtime_backend.clone(),
        Some(native.clone()),
        None,
        Some(Arc::new(LogoutReady::default())),
    );
    let mut auth = fixture.auth.load().unwrap().unwrap();
    auth.broker.as_mut().unwrap().confirmed_device_id = Some("device".into());
    fixture.auth.save(&auth).unwrap();
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    let access = fixture.client.access(None).await.unwrap();
    let request = fixture.client.background(BackgroundAction::Provision);
    tokio::pin!(request);
    poll_pending(request.as_mut()).await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while native.calls.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let meta = || fixture.auth.load().unwrap().unwrap().broker.unwrap();
    assert!(meta().pending_recovery.is_some());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    assert!(u128::from(native.first_expiry.lock().unwrap().unwrap()) <= now + 8_100);
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(1500)).await;
    tokio::time::advance(Duration::from_secs(12)).await;
    tokio::time::resume();
    assert!(matches!(request.await, Err(PrivateError::Timeout)));
    assert!(meta().pending_recovery.is_none());
    assert_eq!(native.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        fixture.client.access(None).await.unwrap().access_token(),
        access.access_token()
    );
    fixture
        .client
        .background(BackgroundAction::Provision)
        .await
        .unwrap();
    assert_eq!(native.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn stalled_provision_preserves_ipc_auth_and_allows_retry() {
    check_stalled_provision(false).await;
}

#[tokio::test]
async fn stalled_latest_provision_reserves_time_to_settle_owner_before_reply() {
    check_stalled_provision(true).await;
}

async fn check_stalled_provision(latest: bool) {
    let native = Arc::new(HangFirstProvision {
        calls: AtomicUsize::new(0),
        first_expiry: Mutex::new(None),
    });
    let api = ClientApi::new("http://127.0.0.1:9").unwrap();
    let fixture = if latest {
        let initial = Fixture::new(api.clone(), true);
        Fixture::from_records_with_commands(
            tempfile::tempdir().unwrap(),
            api,
            initial.auth_backend.clone(),
            initial.runtime_backend.clone(),
            Some(native.clone()),
            None,
            Some(Arc::new(LogoutReady::default())),
        )
    } else {
        Fixture::with_background(api, true, Some(native.clone()))
    };
    let mut initial = fixture.auth.load().unwrap().unwrap();
    initial.broker.as_mut().unwrap().confirmed_device_id = Some("device".into());
    fixture.auth.save(&initial).unwrap();
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    let original = fixture.client.access(None).await.unwrap();
    if latest {
        let saved = fixture.auth.load().unwrap().unwrap().broker.unwrap();
        let held = crate::auth_broker::hold_test_issuance(&fixture.broker).await;
        let blocked = tokio::time::timeout(
            REQUEST_BUDGET - Duration::from_secs(1),
            fixture.client.background(BackgroundAction::Provision),
        )
        .await
        .expect("issuance consumed the reply margin");
        assert!(matches!(blocked, Err(PrivateError::Timeout)));
        drop(held);
        let fresh = fixture.auth.load().unwrap().unwrap().broker.unwrap();
        assert_eq!(saved.next_attempt, fresh.next_attempt);
        assert!(fresh.pending_recovery.is_none());
        assert_eq!(native.calls.load(Ordering::SeqCst), 0);
        assert!(!fixture.client.is_channel_closed());
    }
    let started = Instant::now();
    let response = fixture.client.background(BackgroundAction::Provision).await;
    if latest {
        assert!(started.elapsed() < REQUEST_BUDGET - Duration::from_millis(1200));
    }
    assert!(
        matches!(response, Err(PrivateError::RecoveryRequired)),
        "{response:?}"
    );
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    assert!(
        u128::from(native.first_expiry.lock().unwrap().unwrap()) <= now_ms,
        "late native writes must already be fenced when the owner returns"
    );
    assert!(fixture
        .auth
        .load()
        .unwrap()
        .unwrap()
        .broker
        .unwrap()
        .pending_recovery
        .is_none());
    fixture.child.check(&transport::scope(&original)).unwrap();
    assert_eq!(
        fixture.client.access(None).await.unwrap().access_token(),
        original.access_token()
    );
    fixture
        .client
        .background(BackgroundAction::Provision)
        .await
        .unwrap();
    assert_eq!(native.calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        fixture.auth.load().unwrap().unwrap().refresh_token,
        initial.refresh_token
    );
}

#[derive(Default)]
struct HeldProvision {
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl PrivateBackgroundDispatcher for HeldProvision {
    async fn prepare_revocation(&self, _: u64) -> Result<(), crate::BrokerError> {
        Ok(())
    }

    async fn dispatch(
        &self,
        _: crate::NativeAuthRequest,
        action: BackgroundAction,
    ) -> Result<Option<nelomai_client_api::TokenResponse>, crate::NativeAuthFailure> {
        assert!(matches!(action, BackgroundAction::Provision));
        self.entered.notify_one();
        self.release.notified().await;
        Ok(None)
    }
}

#[tokio::test]
async fn android_start_waits_for_inflight_provision_and_rechecks_owner() {
    for logout in [false, true] {
        check_start_during_provision(logout).await;
    }
}

async fn check_start_during_provision(logout: bool) {
    use nelomai_client_core::CoreError;
    let (api, _, server) = logout_panel().await;
    let provision = Arc::new(HeldProvision::default());
    let fixture = Fixture::with_background(api, true, Some(provision.clone()));
    let mut initial = fixture.auth.load().unwrap().unwrap();
    initial.broker.as_mut().unwrap().confirmed_device_id = Some("device".into());
    fixture.auth.save(&initial).unwrap();
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    let access = fixture.client.access(None).await.unwrap();
    let pending = fixture.client.background(BackgroundAction::Provision);
    tokio::pin!(pending);
    tokio::select! {
        result = &mut pending => panic!("provision completed before release: {result:?}"),
        _ = provision.entered.notified() => {},
    }
    let read = fixture.client.start_bootstrap(&access);
    tokio::pin!(read);
    tokio::select! {
        result = &mut read => panic!("Start returned during provision: {result:?}"),
        _ = tokio::time::sleep(Duration::from_millis(100)) => {},
    }
    if logout {
        fixture.client.logout().await.unwrap();
        assert!(matches!(pending.await, Err(PrivateError::Cancelled)));
        assert!(matches!(
            read.await,
            Err(CoreError::StartCancelled | CoreError::SignedOut)
        ));
    } else {
        provision.release.notify_one();
        pending.await.unwrap();
        assert!(read.await.unwrap().is_none());
        assert_eq!(fixture.client.access(None).await.unwrap(), access);
    }
    server.abort();
}

#[tokio::test]
async fn android_split_policy_read_waits_for_inflight_provision_without_losing_login() {
    check_android_split_policy_read(false).await;
}

#[tokio::test]
async fn android_split_policy_read_cannot_outlive_logout_during_provision() {
    check_android_split_policy_read(true).await;
}

async fn check_android_split_policy_read(logout_during_provision: bool) {
    use nelomai_client_core::{ClientCore, CoreError, NoopLogger};
    use nelomai_client_tunnel::TunnelPlatform;

    let (api, logout_calls, server) = logout_panel().await;
    let provision = Arc::new(HeldProvision::default());
    let fixture = Fixture::with_background(api.clone(), true, Some(provision.clone()));
    let mut initial = fixture.auth.load().unwrap().unwrap();
    initial.broker.as_mut().unwrap().confirmed_device_id = Some("device".into());
    fixture.auth.save(&initial).unwrap();
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    let before = fixture.client.access(None).await.unwrap();
    let policy = serde_json::from_str(include_str!(
        "../../../../contracts/fixtures/valid/split-tunnel-policy.json"
    ))
    .unwrap();
    let split = Arc::new(fixture.record.split());
    let saved = StoredSplitTunnelState {
        cached_policy: Some(policy),
        ..StoredSplitTunnelState::default()
    };
    split.save(&saved).unwrap();
    let core = ClientCore::with_split_tunnel_store(
        Arc::new(api),
        Arc::new(fixture.record.operational()),
        split.clone(),
        fixture.client.clone(),
        fixture.local.clone(),
        Arc::new(NoopLogger),
    );

    let pending = fixture.client.background(BackgroundAction::Provision);
    tokio::pin!(pending);
    tokio::select! {
        result = &mut pending => panic!("provision completed before release: {result:?}"),
        _ = provision.entered.notified() => {},
    }
    assert_eq!(
        fixture.client.state().await.unwrap(),
        RuntimeAuthState::RecoveryRequired
    );

    let read = core.saved_split_tunnel_policy(TunnelPlatform::Android);
    tokio::pin!(read);
    tokio::select! {
        result = &mut read => panic!("Split-tunnel returned during provision: {result:?}"),
        _ = tokio::time::sleep(Duration::from_millis(100)) => {},
    }
    let writers = fixture.local.runtime_writer_gates();
    let quiescence = tokio::time::timeout(Duration::from_millis(200), writers.quiesce())
        .await
        .expect("a waiting policy read must leave the Stop writer gates free");
    drop(quiescence);
    if logout_during_provision {
        core.sign_out().await.unwrap();
        assert!(matches!(pending.await, Err(PrivateError::Cancelled)));
        assert!(matches!(
            read.await,
            Err(CoreError::StartCancelled | CoreError::SignedOut)
        ));
    } else {
        provision.release.notify_one();
        pending.await.unwrap();
        assert_eq!(read.await.unwrap(), saved.cached_policy);
        assert_eq!(split.load().unwrap(), saved);
        assert_eq!(fixture.client.access(None).await.unwrap(), before);

        fixture.broker.begin_background_recovery().await.unwrap();
        let unresolved = fixture.auth.load().unwrap();
        assert!(matches!(
            core.saved_split_tunnel_policy(TunnelPlatform::Android)
                .await,
            Err(CoreError::AuthRecoveryRequired)
        ));
        assert_eq!(fixture.auth.load().unwrap(), unresolved);
        core.sign_out().await.unwrap();
    }
    assert_eq!(logout_calls.load(Ordering::SeqCst), 1);
    assert!(matches!(
        core.saved_split_tunnel_policy(TunnelPlatform::Android)
            .await,
        Err(CoreError::SignedOut)
    ));
    server.abort();
}

#[tokio::test]
async fn logout_releases_runtime_writer_during_owner_refresh_and_preflight() {
    use nelomai_client_core::CoreError;
    for preflight in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let entered = Arc::new(tokio::sync::Notify::new());
        let incoming = entered.clone();
        let refresh = axum::routing::post(move || {
            incoming.notify_one();
            std::future::pending::<()>()
        });
        let router = axum::Router::new()
            .route("/api/client/v1/auth/refresh-recoverable", refresh.clone())
            .route("/api/client/v1/auth/refresh", refresh)
            .route("/api/client/v1/auth/logout-runtime", axum::routing::post(|| async {
                axum::Json(serde_json::json!({"api_version":"1","request_id":"synthetic","code":"session_revoked_cleanup_accepted"}))
            }));
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let fixture = Fixture::new(api, true);
        let mut initial = fixture.auth.load().unwrap().unwrap();
        initial.broker.as_mut().unwrap().confirmed_device_id = Some("device".into());
        fixture.auth.save(&initial).unwrap();
        fixture
            .parent
            .admit_empty_current(&fixture.broker)
            .await
            .unwrap();
        let old = fixture.client.access(None).await.unwrap();
        // The second case waits for issuance held outside the child IPC.
        let outside = if preflight {
            let broker = fixture.broker.clone();
            let stale = old.clone();
            let task = tokio::spawn(async move { broker.access_token(Some(&stale)).await });
            tokio::time::timeout(Duration::from_secs(2), entered.notified())
                .await
                .unwrap();
            Some(task)
        } else {
            None
        };
        let writers = fixture.local.runtime_writer_gates();
        let gate = writers.lifecycle();
        let client = fixture.client.clone();
        let mut pending = tokio::spawn(async move {
            let _guard = gate.lock().await;
            client.access((!preflight).then_some(&old)).await
        });
        if preflight {
            assert!(
                tokio::time::timeout(Duration::from_millis(100), &mut pending)
                    .await
                    .is_err()
            );
        } else {
            tokio::time::timeout(Duration::from_secs(2), entered.notified())
                .await
                .unwrap();
        }
        assert!(writers.lifecycle().try_lock().is_err());
        fixture.client.logout().await.unwrap();
        drop(
            tokio::time::timeout(Duration::from_secs(1), writers.quiesce())
                .await
                .expect("Logout Prepare blocked by owner refresh"),
        );
        assert!(matches!(
            pending.await.unwrap(),
            Err(CoreError::StartCancelled | CoreError::SignedOut)
        ));
        assert_eq!(
            fixture.client.state().await.unwrap(),
            RuntimeAuthState::LoggedOut
        );
        if let Some(task) = outside {
            task.abort();
        }
        server.abort();
    }
}

async fn logout_panel() -> (ClientApi, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let incoming = calls.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let router = axum::Router::new().route("/api/client/v1/auth/logout-runtime", axum::routing::post(move || {
        incoming.fetch_add(1, Ordering::SeqCst);
        async { axum::Json(serde_json::json!({"api_version":"1","request_id":"synthetic","code":"session_revoked_cleanup_accepted"})) }
    }));
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (api, calls, server)
}

impl Fixture {
    fn enable_android_logout(
        &mut self,
        path: &std::path::Path,
        clear: impl Fn() -> Result<(), PrivateError> + Send + Sync + 'static,
    ) {
        Arc::get_mut(&mut self.client)
            .unwrap()
            .enable_android_logout_recovery(path.into(), move |_| clear());
    }
}

#[tokio::test]
async fn android_logout_replays_after_eof_before_broker_receives_request() {
    android_logout_replay_after_replacement(false).await;
}

#[tokio::test]
async fn android_logout_resumes_the_brokers_pending_revocation() {
    android_logout_replay_after_replacement(true).await;
}

async fn android_logout_replay_after_replacement(broker_persisted: bool) {
    let (api, calls, server) = logout_panel().await;
    let state = tempfile::tempdir().unwrap();
    let marker = state.path().join("logout-intent-v1.json");
    let mut original = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), true);
    original.enable_android_logout(&marker, || panic!("clear before confirmation"));
    original.client.state().await.unwrap();
    original.parent.revoke_peer();
    original.client.wait_for_channel_close().await;

    assert!(original.client.logout().await.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(marker.is_file(), "the request must survive the old runtime");
    assert_eq!(
        original.broker.auth_state().await.unwrap(),
        crate::BrokerAuthState::Active
    );

    if broker_persisted {
        // Simulate a broker that persisted its logout fence before losing
        // panel access. The new broker gets the same protected record.
        assert!(original.broker.logout().await.is_err());
        assert_eq!(
            original.broker.auth_state().await.unwrap(),
            crate::BrokerAuthState::LogoutPending
        );
    }
    let mut replacement = Fixture::from_records(
        tempfile::tempdir().unwrap(),
        api,
        original.auth_backend.clone(),
        original.runtime_backend.clone(),
        None,
        None,
    );
    drop(original);
    let clears = Arc::new(AtomicUsize::new(0));
    let count = clears.clone();
    replacement.enable_android_logout(&marker, move || {
        count.fetch_add(1, Ordering::SeqCst);
        Ok(())
    });
    assert!(replacement
        .client
        .recover_pending_android_logout()
        .await
        .unwrap());
    assert_eq!(
        replacement.client.state().await.unwrap(),
        RuntimeAuthState::LoggedOut
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(clears.load(Ordering::SeqCst), 1);
    assert!(!marker.exists());
    assert!(!replacement
        .client
        .recover_pending_android_logout()
        .await
        .unwrap());
    server.abort();
}

#[derive(Default)]
struct LogoutReady {
    entered: tokio::sync::Notify,
    hold: bool,
    cancel_once: AtomicBool,
    timeout_once: AtomicBool,
}

#[async_trait::async_trait]
impl crate::host::PrivateOwnerCommands for LogoutReady {
    async fn dispatch(
        &self,
        _target: &RuntimeTarget,
        request: crate::host::HostRequestV1,
        _deadline: Instant,
    ) -> Result<crate::host::HostResponseV1, PrivateError> {
        assert!(matches!(request, crate::host::HostRequestV1::RuntimeReady));
        self.entered.notify_one();
        if self.hold {
            std::future::pending::<()>().await;
        }
        if self.cancel_once.swap(false, Ordering::SeqCst) {
            return Err(PrivateError::Cancelled);
        }
        if self.timeout_once.swap(false, Ordering::SeqCst) {
            return Err(PrivateError::Timeout);
        }
        Ok(crate::host::HostResponseV1::Done)
    }
}

#[derive(Default)]
struct LoginAdmissionCommands {
    fenced: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl crate::host::PrivateOwnerCommands for LoginAdmissionCommands {
    fn check_fenced_login(&self) -> Result<(), PrivateError> {
        if self.fenced.load(Ordering::SeqCst) {
            return Err(PrivateError::RecoveryRequired);
        }
        Ok(())
    }

    async fn dispatch(
        &self,
        _: &RuntimeTarget,
        _: crate::host::HostRequestV1,
        _: Instant,
    ) -> Result<crate::host::HostResponseV1, PrivateError> {
        panic!("the password request must not dispatch a host command")
    }
}

#[tokio::test]
async fn android_logout_lost_reply_retries_quick_clear_without_reissuing_logout() {
    let (api, calls, server) = logout_panel().await;
    let state = tempfile::tempdir().unwrap();
    let marker = state.path().join("logout-intent-v1.json");
    let initial = Fixture::new(api.clone(), true);
    let pause = Arc::new(LogoutReady {
        hold: true,
        ..LogoutReady::default()
    });
    let mut original = Fixture::from_records_with_commands(
        tempfile::tempdir().unwrap(),
        api.clone(),
        initial.auth_backend.clone(),
        initial.runtime_backend.clone(),
        None,
        None,
        Some(pause.clone()),
    );
    drop(initial);
    original.enable_android_logout(&marker, || panic!("clear before confirmation"));
    let client = original.client.clone();
    let logout = tokio::spawn(async move { client.logout().await });
    tokio::time::timeout(REQUEST_BUDGET, pause.entered.notified())
        .await
        .unwrap();
    let confirmed = original.auth.load().unwrap().unwrap();
    assert_eq!(confirmed.logout_state, LogoutState::LoggedOut);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    original.parent.revoke_peer();
    assert!(logout.await.unwrap().is_err());

    let mut replacement = Fixture::from_records_with_commands(
        tempfile::tempdir().unwrap(),
        api,
        original.auth_backend.clone(),
        original.runtime_backend.clone(),
        None,
        None,
        Some(Arc::new(LogoutReady {
            cancel_once: AtomicBool::new(true),
            ..LogoutReady::default()
        })),
    );
    drop(original);
    let clears = Arc::new(AtomicUsize::new(0));
    let count = clears.clone();
    replacement.enable_android_logout(&marker, move || {
        if count.fetch_add(1, Ordering::SeqCst) == 0 {
            return Err(PrivateError::RecoveryRequired);
        }
        Ok(())
    });
    assert_eq!(
        replacement.client.recover_pending_android_logout().await,
        Err(PrivateError::RecoveryRequired)
    );
    assert!(marker.is_file());
    assert_eq!(
        clears.load(Ordering::SeqCst),
        0,
        "cancelled readiness must retain the intent"
    );
    assert_eq!(
        replacement.client.recover_pending_android_logout().await,
        Err(PrivateError::RecoveryRequired)
    );
    assert!(marker.is_file());
    assert!(replacement
        .client
        .recover_pending_android_logout()
        .await
        .unwrap());
    assert_eq!(clears.load(Ordering::SeqCst), 2);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        replacement.auth.load().unwrap().unwrap().auth_epoch,
        confirmed.auth_epoch + 2
    );
    assert!(!marker.exists());
    server.abort();
}

#[tokio::test]
async fn android_logout_passive_admission_and_login_cannot_wait_past_the_gate_budget() {
    let (api, calls, server) = logout_panel().await;
    let mut runtime = Fixture::new(api, true);
    let marker = runtime._root.path().join("logout-intent-v1.json");
    runtime.enable_android_logout(&marker, || Ok(()));
    let recovery = runtime.client.android_logout.as_ref().unwrap();
    let guard = recovery.hold_admission().await;
    tokio::time::pause();
    let mut background = Box::pin(runtime.client.recover_pending_android_logout());
    let mut login = Box::pin(runtime.client.prepare_android_login(recovery));
    poll_pending(background.as_mut()).await;
    poll_pending(login.as_mut()).await;
    tokio::time::advance(REQUEST_BUDGET - Duration::from_millis(1)).await;
    poll_pending(background.as_mut()).await;
    poll_pending(login.as_mut()).await;
    tokio::time::advance(Duration::from_millis(2)).await;
    let bound = Duration::from_millis(5);
    assert_eq!(
        tokio::time::timeout(bound, background).await,
        Ok(Err(PrivateError::Timeout))
    );
    assert!(matches!(
        tokio::time::timeout(bound, login).await,
        Ok(Err(PrivateError::Timeout))
    ));
    drop(guard);
    tokio::time::resume();
    assert_eq!(
        runtime.client.recover_pending_android_logout().await,
        Ok(false)
    );
    assert!(!marker.exists());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    server.abort();
}

#[tokio::test]
async fn android_login_queued_behind_a_timed_out_logout_rechecks_admission_before_password() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let router = axum::Router::new()
        .route("/api/client/v1/auth/logout-runtime", axum::routing::post(|| async {
            axum::Json(serde_json::json!({"api_version":"1","request_id":"synthetic","code":"session_revoked_cleanup_accepted"}))
        }))
        .route("/api/client/v1/auth/login", axum::routing::post(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            async { axum::http::StatusCode::BAD_REQUEST }
        }));
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let original = Fixture::new(api.clone(), true);
    let marker = original._root.path().join("logout-intent-v1.json");
    let mut runtime = Fixture::from_records_with_commands(
        tempfile::tempdir().unwrap(),
        api,
        original.auth_backend.clone(),
        original.runtime_backend.clone(),
        None,
        None,
        Some(Arc::new(LogoutReady {
            timeout_once: AtomicBool::new(true),
            ..LogoutReady::default()
        })),
    );
    let (scope, _) = runtime.broker.observe_stamped().await.unwrap();
    crate::selection::atomic_nonsecret_write(
        &marker,
        &serde_json::to_vec(&serde_json::json!({"scope": scope, "confirmed": false})).unwrap(),
    )
    .unwrap();
    let observed = calls.clone();
    runtime.enable_android_logout(&marker, move || {
        assert_eq!(observed.load(Ordering::SeqCst), 0);
        Ok(())
    });
    let (scheduled, login) = tokio::join!(
        biased;
        runtime.client.recover_pending_android_logout(),
        runtime.client.login(RuntimeLogin {
            login: "synthetic".into(), password: "synthetic".into(), device_name: "fixture".into(),
        }),
    );
    assert_eq!(scheduled, Err(PrivateError::Timeout));
    assert!(login.is_err(), "the test panel rejects the password");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(!marker.exists());
    server.abort();
}

#[tokio::test]
async fn android_logout_retries_a_slow_panel_on_the_same_replacement_channel() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let operations = Arc::new(Mutex::new(Vec::new()));
    let received = operations.clone();
    let server = tokio::spawn(async move {
        let router = axum::Router::new().route(
            "/api/client/v1/auth/logout-runtime",
            axum::routing::post(move |axum::Json(request): axum::Json<nelomai_client_api::RuntimeLogoutRequest>| {
                let first = {
                    let mut ids = received.lock().unwrap();
                    ids.push(request.operation_id);
                    ids.len() == 1
                };
                async move {
                    if first {
                        std::future::pending::<()>().await;
                    }
                    axum::Json(serde_json::json!({"api_version":"1","request_id":"synthetic","code":"session_revoked_cleanup_accepted"}))
                }
            }),
        );
        axum::serve(listener, router).await.unwrap();
    });
    let original = Fixture::new(api.clone(), true);
    let marker = original._root.path().join("logout-intent-v1.json");
    let mut replacement = Fixture::from_records_with_commands(
        tempfile::tempdir().unwrap(),
        api,
        original.auth_backend.clone(),
        original.runtime_backend.clone(),
        None,
        None,
        Some(Arc::new(LogoutReady::default())),
    );
    let (scope, _) = replacement.broker.observe_stamped().await.unwrap();
    crate::selection::atomic_nonsecret_write(
        &marker,
        &serde_json::to_vec(&serde_json::json!({"scope": scope, "confirmed": false})).unwrap(),
    )
    .unwrap();
    let clears = Arc::new(AtomicUsize::new(0));
    let count = clears.clone();
    replacement.enable_android_logout(&marker, move || {
        count.fetch_add(1, Ordering::SeqCst);
        Ok(())
    });

    // A user retry can join a scheduler pass while it is waiting on the
    // panel. The next independent attempt must still be free to retry.
    assert!(replacement.client.logout_recovery_pending());
    // RuntimeStartup prepares this check before the scheduler lock. A new
    // wake from the failed click must not start another replay for this waiter.
    let queued_bootstrap = replacement.client.recover_pending_android_logout();
    let after_recovery = replacement.client.recover_pending_android_logout();
    let (scheduled, clicked, login) = tokio::join!(
        biased;
        replacement.client.recover_pending_android_logout(),
        replacement.client.logout(),
        replacement.client.login(RuntimeLogin {
            login: "synthetic".into(), password: "synthetic".into(), device_name: "fixture".into(),
        }),
    );
    // Login may recheck after an immediate rejection. Waiting through the
    // full panel timeout leaves no time for another protected Stop and ACK.
    assert!(matches!(
        login,
        Err(nelomai_client_core::CoreError::Api(
            nelomai_client_core::CoreApiError::Retryable
        ))
    ));
    assert_eq!(scheduled, Err(PrivateError::Timeout));
    assert!(matches!(
        clicked,
        Err(nelomai_client_core::CoreError::Api(
            nelomai_client_core::CoreApiError::Retryable
        ))
    ));
    assert_eq!(operations.lock().unwrap().len(), 1);
    assert_eq!(queued_bootstrap.await, Err(PrivateError::Timeout));
    // Both the worker wake and UI bootstrap can be created *after* the
    // failed command returns. They must not pay another full HTTP budget.
    for _ in 0..2 {
        assert_eq!(
            replacement.client.recover_pending_android_logout().await,
            Err(PrivateError::Timeout)
        );
    }
    assert_eq!(operations.lock().unwrap().len(), 1);
    assert!(replacement.client.logout_recovery_pending());
    assert_eq!(clears.load(Ordering::SeqCst), 0);
    assert!(marker.is_file());
    assert_eq!(
        replacement.client.state().await.unwrap(),
        RuntimeAuthState::LogoutPending
    );
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::time::resume();
    // A click queued behind a successful retry joins the same operation.
    let (scheduled, clicked) = tokio::join!(
        biased;
        replacement.client.recover_pending_android_logout(),
        replacement.client.logout(),
    );
    assert_eq!(scheduled, Ok(true));
    clicked.unwrap();
    assert_eq!(
        replacement.client.state().await.unwrap(),
        RuntimeAuthState::LoggedOut
    );
    assert_eq!(clears.load(Ordering::SeqCst), 1);
    assert!(!replacement.client.logout_recovery_pending());
    assert_eq!(after_recovery.await, Ok(false));
    // A subsequent independent click must still fence queued logins.
    replacement.client.logout().await.unwrap();
    assert_eq!(clears.load(Ordering::SeqCst), 2);
    let ids = operations.lock().unwrap();
    assert_eq!(ids.len(), 2);
    assert_eq!(ids[0], ids[1], "repeat the protected operation");
    assert!(!marker.exists());
    server.abort();
}

#[tokio::test]
async fn android_logout_retries_a_slow_stop_after_confirmed_panel_logout() {
    use nelomai_client_core::{CoreApiError, CoreError};
    let (api, calls, server) = logout_panel().await;
    let original = Fixture::new(api.clone(), true);
    let marker = original._root.path().join("logout-intent-v1.json");
    let mut runtime = Fixture::from_records_with_commands(
        tempfile::tempdir().unwrap(),
        api,
        original.auth_backend.clone(),
        original.runtime_backend.clone(),
        None,
        None,
        Some(Arc::new(LogoutReady::default())),
    );
    let clears = Arc::new(AtomicUsize::new(0));
    let count = clears.clone();
    runtime.enable_android_logout(&marker, move || {
        count.fetch_add(1, Ordering::SeqCst);
        Ok(())
    });
    runtime.tunnel.5.store(true, Ordering::SeqCst);
    assert!(!runtime.client.logout_recovery_pending());
    let (clicked, scheduled) = tokio::join!(
        biased;
        runtime.client.logout(),
        async {
            assert!(runtime.client.logout_recovery_pending());
            runtime.client.recover_pending_android_logout().await
        },
    );
    assert!(matches!(
        clicked,
        Err(CoreError::Api(CoreApiError::Retryable))
    ));
    assert_eq!(scheduled, Err(PrivateError::Timeout));
    assert!(runtime.client.logout_recovery_pending());
    assert_eq!(
        runtime.client.state().await.unwrap(),
        RuntimeAuthState::LoggedOut
    );
    assert_eq!(clears.load(Ordering::SeqCst), 0);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    runtime.tunnel.5.store(false, Ordering::SeqCst);
    // The native stop already in flight must settle before a retry may pass
    // the local stop gate. Releasing this fake models that bounded response.
    runtime.tunnel.6.notify_one();
    assert_eq!(
        runtime.client.recover_pending_android_logout().await,
        Err(PrivateError::Timeout)
    );
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::time::resume();
    // Login admission between replay and the click invalidates the shared
    // success. The second Logout must fence that newly admitted Login.
    let recovery = runtime.client.android_logout.as_ref().unwrap();
    let (scheduled, login, clicked) = tokio::join!(
        biased;
        runtime.client.recover_pending_android_logout(),
        runtime.client.prepare_android_login(recovery),
        runtime.client.logout(),
    );
    assert_eq!(scheduled, Ok(true));
    assert!(login.unwrap().is_none());
    clicked.unwrap();
    assert_eq!(clears.load(Ordering::SeqCst), 2);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(!marker.exists());
    server.abort();
}

#[tokio::test]
async fn android_logout_requires_stop_ack_even_if_already_logged_out_without_receipt() {
    let (api, calls, server) = logout_panel().await;
    let mut runtime = Fixture::new(api, true);
    runtime.broker.logout().await.unwrap();
    assert!(runtime
        .broker
        .completed_runtime_logout()
        .await
        .unwrap()
        .is_none());
    let journal = tempfile::tempdir().unwrap();
    let marker = journal.path().join("logout-intent-v1.json");
    let clears = Arc::new(AtomicUsize::new(0));
    let count = clears.clone();
    runtime.enable_android_logout(&marker, move || {
        count.fetch_add(1, Ordering::SeqCst);
        Ok(())
    });
    runtime.tunnel.2.store(true, Ordering::SeqCst);
    assert!(runtime.client.logout().await.is_err());
    assert_eq!(
        runtime.client.state().await.unwrap(),
        RuntimeAuthState::LoggedOut
    );
    assert!(runtime
        .client
        .recover_pending_android_logout()
        .await
        .is_err());
    assert!(marker.is_file());
    assert_eq!(clears.load(Ordering::SeqCst), 0);
    runtime.tunnel.2.store(false, Ordering::SeqCst);
    assert!(runtime
        .client
        .recover_pending_android_logout()
        .await
        .unwrap());
    assert_eq!(clears.load(Ordering::SeqCst), 1);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    server.abort();
}

#[tokio::test]
async fn android_logout_keeps_intent_while_cancelled_login_outcome_is_unknown() {
    use nelomai_client_core::CoreError;
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let router = axum::Router::new()
        .route("/api/client/v1/auth/login", axum::routing::post({
            let entered = entered.clone();
            let release = release.clone();
            move || {
                let entered = entered.clone();
                let release = release.clone();
                async move {
                    entered.notify_one();
                    release.notified().await;
                    axum::Json(serde_json::json!({"api_version":"1","request_id":"synthetic","token_type":"Bearer","access_token":"late-access","access_expires_in":900,"refresh_token":"late-refresh","refresh_expires_in":3600,"access":{"state":"active","can_login":true,"can_connect":true,"expires_at":null},"device":{"id":"device","name":"synthetic","platform":"macos","container_version":"0.2.16","runtime_version":"0.2.16","runtime_contract_version":1,"runtime_slot":"stable","session_generation":1}}))
                }
            }
        }))
        .route("/api/client/v1/auth/logout-runtime", axum::routing::post(|| async { axum::Json(serde_json::json!({"api_version":"1","request_id":"synthetic","code":"session_revoked_cleanup_accepted"})) }));
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let mut runtime = Fixture::new(api, false);
    let journal = tempfile::tempdir().unwrap();
    let marker = journal.path().join("logout-intent-v1.json");
    let clears = Arc::new(AtomicUsize::new(0));
    let count = clears.clone();
    runtime.enable_android_logout(&marker, move || {
        count.fetch_add(1, Ordering::SeqCst);
        Ok(())
    });
    let client = runtime.client.clone();
    let login = tokio::spawn(async move { client.login(password_login()).await });
    tokio::time::timeout(Duration::from_secs(1), entered.notified())
        .await
        .unwrap();
    assert!(matches!(
        runtime.client.logout().await,
        Err(CoreError::AuthenticationOutcomeUnknown)
    ));
    assert_eq!(
        runtime.client.recover_pending_android_logout().await,
        Err(PrivateError::OutcomeUnknown)
    );
    assert_eq!(clears.load(Ordering::SeqCst), 0);
    assert!(marker.is_file());
    release.notify_one();
    assert!(login.await.unwrap().is_err());
    assert!(runtime
        .client
        .recover_pending_android_logout()
        .await
        .unwrap());
    assert_eq!(clears.load(Ordering::SeqCst), 1);
    assert!(!marker.exists());
    server.abort();
}

#[tokio::test]
async fn android_logout_recovers_after_two_epoch_steps_in_the_same_family() {
    let (api, calls, server) = logout_panel().await;
    let original = Fixture::new(api.clone(), true);
    let marker = original._root.path().join("logout-intent-v1.json");
    let mut runtime = Fixture::from_records_with_commands(
        tempfile::tempdir().unwrap(),
        api,
        original.auth_backend.clone(),
        original.runtime_backend.clone(),
        None,
        None,
        Some(Arc::new(LogoutReady::default())),
    );
    let (source, _) = runtime.broker.observe_stamped().await.unwrap();
    crate::selection::atomic_nonsecret_write(
        &marker,
        &serde_json::to_vec(&serde_json::json!({"scope": source, "confirmed": false})).unwrap(),
    )
    .unwrap();
    let mut saved = runtime.auth.load().unwrap().unwrap();
    saved.auth_epoch += 1;
    runtime.auth.save(&saved).unwrap();
    runtime.broker.logout().await.unwrap();
    assert_eq!(
        runtime.auth.load().unwrap().unwrap().auth_epoch,
        saved.auth_epoch + 1
    );
    let clears = Arc::new(AtomicUsize::new(0));
    let count = clears.clone();
    runtime.enable_android_logout(&marker, move || {
        count.fetch_add(1, Ordering::SeqCst);
        Ok(())
    });
    assert!(runtime
        .client
        .recover_pending_android_logout()
        .await
        .unwrap());
    assert_eq!(clears.load(Ordering::SeqCst), 1);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(!marker.exists());
    server.abort();
}

#[tokio::test]
async fn android_logout_quick_clear_timeout_keeps_confirmation_and_retries_only_cleanup() {
    let (api, calls, server) = logout_panel().await;
    let original = Fixture::new(api.clone(), true);
    let marker = original._root.path().join("logout-intent-v1.json");
    let mut runtime = Fixture::from_records_with_commands(
        tempfile::tempdir().unwrap(),
        api,
        original.auth_backend.clone(),
        original.runtime_backend.clone(),
        None,
        None,
        Some(Arc::new(LogoutReady::default())),
    );
    let clears = Arc::new(AtomicUsize::new(0));
    let count = clears.clone();
    tokio::time::pause();
    let before = Instant::now();
    Arc::get_mut(&mut runtime.client)
        .unwrap()
        .enable_android_logout_recovery(marker.clone(), move |deadline| {
            if count.fetch_add(1, Ordering::SeqCst) == 0 {
                assert_eq!(deadline, before + REQUEST_BUDGET);
                return Err(PrivateError::Timeout);
            }
            Ok(())
        });
    let mut logout = Box::pin(runtime.client.logout());
    poll_pending(logout.as_mut()).await;
    tokio::time::advance(Duration::from_millis(250)).await;
    tokio::time::resume();
    assert!(logout.await.is_err());
    assert!(marker.is_file());
    assert_eq!(
        runtime.client.recover_pending_android_logout().await,
        Err(PrivateError::Timeout)
    );
    assert_eq!(clears.load(Ordering::SeqCst), 1);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::time::resume();
    assert_eq!(
        runtime.client.recover_pending_android_logout().await,
        Ok(true)
    );
    assert_eq!(clears.load(Ordering::SeqCst), 2);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(!marker.exists());
    server.abort();
}

#[tokio::test]
async fn android_logout_retries_failed_quick_clear_before_next_login() {
    use nelomai_client_core::{CoreApiError, CoreError};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let logout_calls = Arc::new(AtomicUsize::new(0));
    let received = logout_calls.clone();
    let server = tokio::spawn(async move {
        let router = axum::Router::new()
            .route("/api/client/v1/auth/logout-runtime", axum::routing::post(move || {
                received.fetch_add(1, Ordering::SeqCst);
                async { axum::Json(serde_json::json!({"api_version":"1","request_id":"synthetic","code":"session_revoked_cleanup_accepted"})) }
            }))
            .route("/api/client/v1/auth/login", axum::routing::post(|| async {
                (axum::http::StatusCode::UNAUTHORIZED, axum::Json(serde_json::json!({
                    "request_id":"synthetic","code":"invalid_credentials","message":"synthetic"
                })))
            }));
        axum::serve(listener, router).await.unwrap();
    });
    let original = Fixture::new(api.clone(), true);
    let marker = original._root.path().join("logout-intent-v1.json");
    let mut runtime = Fixture::from_records_with_commands(
        tempfile::tempdir().unwrap(),
        api,
        original.auth_backend.clone(),
        original.runtime_backend.clone(),
        None,
        None,
        Some(Arc::new(LogoutReady::default())),
    );
    let clears = Arc::new(AtomicUsize::new(0));
    let count = clears.clone();
    runtime.enable_android_logout(&marker, move || {
        if count.fetch_add(1, Ordering::SeqCst) == 0 {
            Err(PrivateError::RecoveryRequired)
        } else {
            Ok(())
        }
    });

    assert!(matches!(
        runtime.client.logout().await,
        Err(CoreError::AuthRecoveryRequired)
    ));
    assert!(marker.is_file());
    let result = runtime.client.login(password_login()).await;
    assert!(
        matches!(result, Err(CoreError::Api(CoreApiError::Rejected { ref code, .. })) if code == "invalid_credentials"),
        "{result:?}"
    );
    assert!(!marker.exists());
    assert_eq!(clears.load(Ordering::SeqCst), 2);
    assert_eq!(logout_calls.load(Ordering::SeqCst), 1);
    server.abort();
}

#[tokio::test]
async fn owner_login_preserves_auth_until_logout_and_startup_cleanup_finish() {
    let (api, _, server) = logout_panel().await;
    let fixture = Fixture::new(api, true);
    let mut auth = fixture.auth.load().unwrap().unwrap();
    auth.broker.as_mut().unwrap().confirmed_device_id =
        Some("11111111-1111-4111-8111-111111111111".into());
    fixture.auth.save(&auth).unwrap();
    fixture.broker.logout().await.unwrap();
    let pending = fixture.auth.load().unwrap().unwrap();
    assert!(pending.completed_runtime_logout.is_some());

    let (owner_socket, runtime_socket) = private_socketpair().unwrap();
    let commands = Arc::new(LoginAdmissionCommands::default());
    let owner = RemoteOwner::new_with_owner(
        owner_socket,
        LaunchBinding::fixture(
            RuntimeTarget {
                container_version: "0.2.16".into(),
                runtime_version: "0.2.16".into(),
                runtime_contract_version: 1,
                runtime_slot: RuntimeSlot::Stable,
            },
            "logout-recovery",
        ),
        RuntimeClientProfile {
            platform: Platform::Macos,
            platform_version: None,
            architecture: "aarch64".into(),
        },
        None,
        Some(commands.clone()),
    )
    .unwrap();
    let _service = owner.serve(fixture.broker.clone()).unwrap();
    let child = Arc::new(ChildAdmission::new(
        "logout-recovery".into(),
        fixture.local.runtime_writer_gates(),
        Arc::new(RuntimeRecordInventory::new(fixture.record.clone(), vec![])),
    ));
    let client = PrivateRuntimeAuthClient::new(runtime_socket, child, fixture.local.clone());
    assert!(matches!(
        client.login(password_login()).await,
        Err(nelomai_client_core::CoreError::AuthRecoveryRequired)
    ));
    assert_eq!(fixture.auth.load().unwrap().unwrap(), pending);

    let receipt = pending.completed_runtime_logout.unwrap();
    fixture
        .broker
        .finish_runtime_logout_cleanup(&receipt)
        .await
        .unwrap();
    commands.fenced.store(true, Ordering::SeqCst);
    let before = fixture.auth.load().unwrap().unwrap();
    assert!(matches!(
        client.login(password_login()).await,
        Err(nelomai_client_core::CoreError::AuthRecoveryRequired)
    ));
    assert_eq!(fixture.auth.load().unwrap().unwrap(), before);
    server.abort();
}

async fn timed_out_logout_can_retry_and_login(budget: Duration) {
    use std::sync::atomic::AtomicBool;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let accept = Arc::new(AtomicBool::new(false));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let server_accept = accept.clone();
    let server_requests = requests.clone();
    let logins = Arc::new(AtomicUsize::new(0));
    let server_logins = logins.clone();
    let router = axum::Router::new()
        .route("/api/client/v1/auth/logout-runtime", axum::routing::post(move |axum::Json(request): axum::Json<serde_json::Value>| {
            let accept = server_accept.clone();
            let requests = server_requests.clone();
            async move {
                requests.lock().unwrap().push(request);
                if !accept.load(Ordering::SeqCst) {
                    std::future::pending::<()>().await;
                }
                axum::Json(serde_json::json!({"api_version":"1","request_id":"synthetic","code":"session_revoked_cleanup_accepted"}))
            }
        }))
        .route("/api/client/v1/auth/login", axum::routing::post(move || {
            server_logins.fetch_add(1, Ordering::SeqCst);
            async { axum::Json(serde_json::json!({
                "api_version":"1","request_id":"synthetic","token_type":"Bearer",
                "access_token":"new-access","access_expires_in":900,"refresh_token":"new-refresh","refresh_expires_in":3600,
                "access":{"state":"active","can_login":true,"can_connect":true,"expires_at":null},
                "device":{"id":"device","name":"synthetic","platform":"macos","container_version":"0.2.16",
                "runtime_version":"0.2.16","runtime_contract_version":1,"runtime_slot":"stable","session_generation":1}
            })) }
        }));
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let fixture = Fixture::new(api, true);
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    let old_access = fixture.client.access(None).await.unwrap();
    let (stamp, _) = fixture.broker.observe_stamped().await.unwrap();
    let started = Instant::now();
    let first_result = fixture
        .client
        .request(
            AuthRequestV1::Logout {
                stamp: Some(stamp),
                cancel_login_request: None,
            },
            started + budget,
        )
        .await;
    assert!(
        matches!(first_result, Err(PrivateError::Timeout)),
        "{first_result:?}"
    );
    assert!(
        started.elapsed() < budget,
        "the timeout reply must fit the original IPC budget"
    );
    assert!(
        fixture.parent.is_connected(),
        "a remote Logout timeout must leave auth usable"
    );
    let saved = fixture.auth.load().unwrap().unwrap();
    assert_eq!(saved.logout_state, LogoutState::Pending);
    let proof = saved.broker.unwrap().pending_logout.unwrap();
    assert!(fixture.tunnel.0.load(Ordering::SeqCst) > 0);
    assert!(fixture.child.check(&transport::scope(&old_access)).is_err());
    assert_eq!(
        fixture.client.state().await.unwrap(),
        RuntimeAuthState::LogoutPending
    );
    assert!(matches!(
        fixture.client.login(password_login()).await,
        Err(nelomai_client_core::CoreError::AuthRecoveryRequired)
    ));
    assert_eq!(logins.load(Ordering::SeqCst), 0);

    accept.store(true, Ordering::SeqCst);
    fixture.client.logout().await.unwrap();
    assert_eq!(
        fixture.auth.load().unwrap().unwrap().logout_state,
        LogoutState::LoggedOut
    );
    {
        let requests = requests.lock().unwrap();
        assert!(requests.len() >= 2);
        for request in requests.iter() {
            assert_eq!(request["operation_id"], proof.operation_id);
            assert_eq!(request["refresh_token"], proof.refresh_proof);
        }
    }
    let access = fixture.client.login(password_login()).await.unwrap();
    assert_eq!(logins.load(Ordering::SeqCst), 1);
    assert_eq!(access.access_token(), "new-access");
    fixture.child.check(&transport::scope(&access)).unwrap();
    assert_eq!(
        fixture.client.state().await.unwrap(),
        RuntimeAuthState::Active
    );
    server.abort();
}

#[tokio::test]
async fn android_logout_does_not_touch_a_new_authenticated_scope() {
    let (api, calls, server) = logout_panel().await;
    let state = tempfile::tempdir().unwrap();
    let marker = state.path().join("logout-intent-v1.json");
    let mut original = Fixture::new(api.clone(), true);
    original.enable_android_logout(&marker, || panic!("clear before confirmation"));
    original.client.state().await.unwrap();
    original.parent.revoke_peer();
    original.client.wait_for_channel_close().await;
    assert!(original.client.logout().await.is_err());
    assert!(marker.is_file());

    let mut replacement = Fixture::new(api, true);
    let before = replacement.auth.load().unwrap();
    replacement.enable_android_logout(&marker, || panic!("clear of a newer login"));
    assert!(!replacement
        .client
        .recover_pending_android_logout()
        .await
        .unwrap());
    assert_eq!(replacement.auth.load().unwrap(), before);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(!marker.exists());
    server.abort();
}

#[tokio::test]
async fn logout_timeout_preserves_pending_proof_and_allows_retry_then_login() {
    timed_out_logout_can_retry_and_login(Duration::from_millis(500)).await;
}

#[tokio::test]
async fn logout_timeout_reply_fits_full_ipc_budget_and_allows_retry_then_login() {
    timed_out_logout_can_retry_and_login(REQUEST_BUDGET).await;
}

#[tokio::test]
async fn owner_originated_logout_revokes_real_child_latch() {
    use nelomai_client_core::{ClientCore, NoopLogger, Phase};
    let (api, calls, server) = logout_panel().await;
    let fixture = Fixture::new(api.clone(), true);
    let core = ClientCore::new(
        Arc::new(api),
        Arc::new(fixture.record.operational()),
        fixture.client.clone(),
        fixture.local.clone(),
        Arc::new(NoopLogger),
    );
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    let access = fixture.client.access(None).await.unwrap();
    fixture.child.check(&transport::scope(&access)).unwrap();
    fixture.broker.logout().await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(
        fixture.child.check(&transport::scope(&access)).is_err(),
        "owner logout must close remote admission"
    );
    assert_eq!(core.state().await.phase, Phase::SignedOut);
    let stops = fixture.tunnel.0.load(Ordering::SeqCst);
    fixture.parent.revoke_peer();
    tokio::time::timeout(Duration::from_secs(1), async {
        while fixture.tunnel.0.load(Ordering::SeqCst) == stops {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        core.state().await.phase,
        Phase::SignedOut,
        "EOF after confirmed logout must not replace it with Error"
    );
    assert!(fixture
        .auth
        .load()
        .unwrap()
        .unwrap()
        .refresh_token
        .is_none());
    server.abort();
}

#[tokio::test]
async fn nlm071_confirmed_revoke_then_eof_remains_signed_out() {
    use nelomai_client_core::{ClientCore, NoopLogger, Phase};
    let api = ClientApi::new("http://127.0.0.1:9").unwrap();
    let fixture = Fixture::new(api.clone(), true);
    fixture
        .parent
        .admit_empty_current(&fixture.broker)
        .await
        .unwrap();
    let access = fixture.client.access(None).await.unwrap();
    let core = ClientCore::new(
        Arc::new(api),
        Arc::new(fixture.record.operational()),
        fixture.client.clone(),
        fixture.local.clone(),
        Arc::new(NoopLogger),
    );
    fixture.local.stop_local_for_transition().await.unwrap();
    let auth_before = fixture.auth.load().unwrap();
    let runtime_before = fixture.record.operational().load().unwrap();
    fixture
        .parent
        .outbox
        .enqueue(
            FrameV1::new(
                fixture.parent.outbox.id().unwrap(),
                MessageV1::Control(ControlV1::Revoke),
            ),
            Instant::now() + REQUEST_BUDGET,
        )
        .unwrap();
    // Ordered scope rejection proves the actual child processed Revoke before EOF.
    assert!(matches!(
        fixture
            .parent
            .control(
                ControlV1::CheckScope {
                    scope: transport::scope(&access)
                },
                Instant::now() + REQUEST_BUDGET
            )
            .await,
        Err(PrivateError::RecoveryRequired)
    ));
    let stops = fixture.tunnel.0.load(Ordering::SeqCst);
    fixture.parent.revoke_peer();
    tokio::time::timeout(Duration::from_secs(1), async {
        while fixture.tunnel.0.load(Ordering::SeqCst) == stops {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(core.state().await.phase, Phase::SignedOut);
    assert!(fixture.client.check_start_barrier().is_err());
    assert_eq!(fixture.auth.load().unwrap(), auth_before);
    assert_eq!(fixture.record.operational().load().unwrap(), runtime_before);
}

#[tokio::test]
async fn closed_or_saturated_revoke_outbox_cannot_suppress_logout_http_or_lose_proof() {
    for saturate in [false, true] {
        let (api, calls, server) = logout_panel().await;
        let fixture = Fixture::new(api, true);
        if saturate {
            // No yield: the real bounded writer outbox fills before its worker
            // can drain. Revoke must fail closed but cleanup must still run.
            for _ in 0..OUTBOX_CAPACITY {
                let id = fixture.parent.outbox.id().unwrap();
                fixture
                    .parent
                    .outbox
                    .enqueue(
                        FrameV1::new(id, MessageV1::Control(ControlV1::Revoke)),
                        Instant::now() + REQUEST_BUDGET,
                    )
                    .unwrap();
            }
        } else {
            fixture.parent.revoke_peer();
        }
        let result = fixture.broker.logout().await;
        assert!(
            result.is_err(),
            "missing physical-stop ACK is not a success"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let saved = fixture.auth.load().unwrap().unwrap();
        assert_eq!(saved.logout_state, LogoutState::LoggedOut);
        assert!(
            saved.refresh_token.is_none(),
            "only real HTTP ACK clears proof"
        );
        tokio::time::timeout(Duration::from_secs(1), async {
            while fixture.tunnel.0.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("EOF must reach independent stop pump");
        assert!(
            fixture.tunnel.0.load(Ordering::SeqCst) > 0,
            "EOF must poll child physical stop"
        );
        server.abort();
    }
}

#[tokio::test]
async fn successor_can_logout_a_rejected_transition_source_over_ipc() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let logouts = Arc::new(AtomicUsize::new(0));
    let observed = logouts.clone();
    let router = axum::Router::new().route(
        "/api/client/v1/auth/logout-runtime",
        axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
            let observed = observed.clone();
            async move {
                assert_eq!(body["refresh_token"], "synthetic-refresh");
                observed.fetch_add(1, Ordering::SeqCst);
                axum::Json(serde_json::json!({"code": "already_inactive"}))
            }
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let fixture = Fixture::new(api, true);
    let mut saved = fixture.auth.load().unwrap().unwrap();
    let target = RuntimeTarget::from_identity(saved.confirmed_identity.as_ref().unwrap());
    let source = RuntimeTarget {
        container_version: "0.2.15".into(),
        runtime_version: "0.2.15".into(),
        runtime_slot: RuntimeSlot::Latest,
        ..target.clone()
    }
    .identity(saved.session_generation)
    .unwrap();
    saved.confirmed_identity = Some(source.clone());
    let meta = saved.broker.as_mut().unwrap();
    meta.confirmed_device_id = Some("old-device".into());
    meta.transition_authorities.push(TransitionAuthorityV1 {
        schema_version: 1,
        reconcile_operation_id: uuid::Uuid::new_v4().to_string(),
        request_fingerprint: "a".repeat(64),
        source_auth_epoch: saved.auth_epoch,
        source_family: meta.family.clone(),
        source_identity: Some(source.clone()),
        source_device_id: "old-device".into(),
        source_scope_fingerprint: "b".repeat(64),
        expected_session_generation: saved.session_generation,
        target_identity: target.identity(None).unwrap(),
        cleanup_contract_version: 1,
        cleanup_access_proof: "synthetic-access".into(),
        resume_refresh_proof: "synthetic-refresh".into(),
        legacy_refresh_completed: false,
        superseded_by: None,
        dispatch_state: TransitionDispatchStateV1::RefreshRejected,
        reconcile_receipt: None,
        resume_ticket: None,
        resume_evidence: None,
    });
    fixture.auth.save(&saved).unwrap();
    fixture.client.logout().await.unwrap();
    let receipt = fixture
        .broker
        .completed_runtime_logout()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(receipt.source.identity, Some(source));
    assert_eq!(receipt.source.device_id, "old-device");
    assert_eq!(
        fixture.client.state().await.unwrap(),
        RuntimeAuthState::LoggedOut
    );
    fixture.client.logout().await.unwrap();
    assert_eq!(logouts.load(Ordering::SeqCst), 1);
    server.abort();
}

async fn stalled_login_fixture() -> (
    Fixture,
    Arc<tokio::sync::Notify>,
    Arc<tokio::sync::Notify>,
    tokio::task::JoinHandle<()>,
) {
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let entered_server = entered.clone();
    let release_server = release.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let router = axum::Router::new()
        .route("/api/client/v1/auth/login", axum::routing::post(move || {
            let entered = entered_server.clone(); let release = release_server.clone();
            async move {
                entered.notify_one(); release.notified().await;
                axum::Json(serde_json::json!({"api_version":"1","request_id":"synthetic","token_type":"Bearer","access_token":"late-access","access_expires_in":900,"refresh_token":"late-refresh","refresh_expires_in":3600,"access":{"state":"active","can_login":true,"can_connect":true,"expires_at":null},"device":{"id":"device","name":"synthetic","platform":"macos","container_version":"0.2.16","runtime_version":"0.2.16","runtime_contract_version":1,"runtime_slot":"stable","session_generation":1}}))
            }
        }))
        .route("/api/client/v1/auth/logout-runtime", axum::routing::post(|| async { axum::Json(serde_json::json!({"api_version":"1","request_id":"synthetic","code":"session_revoked_cleanup_accepted"})) }));
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let fixture = Fixture::new(api, false);
    fixture.client.state().await.unwrap();
    (fixture, entered, release, server)
}

#[tokio::test]
async fn same_client_queued_logout_cancels_queued_login() {
    let (fixture, entered, release, server) = stalled_login_fixture().await;
    let mut held = Vec::new();
    for _ in 0..MAX_PENDING {
        let mut call = Box::pin(fixture.client.state());
        poll_pending(call.as_mut()).await;
        held.push(call);
    }
    let mut login = Box::pin(fixture.client.login(RuntimeLogin {
        login: "synthetic".into(),
        password: "synthetic".into(),
        device_name: "fixture".into(),
    }));
    poll_pending(login.as_mut()).await;
    let mut logout = Box::pin(fixture.client.logout());
    poll_pending(logout.as_mut()).await;
    held.pop().unwrap().await.unwrap();
    poll_pending(login.as_mut()).await;
    tokio::time::timeout(Duration::from_secs(1), entered.notified())
        .await
        .unwrap();
    let issued = fixture.auth.load().unwrap().unwrap();
    assert_eq!(issued.auth_epoch, 1);
    held.pop().unwrap().await.unwrap();
    assert!(logout.await.is_err());
    assert_eq!(
        fixture.auth.load().unwrap().unwrap().logout_state,
        LogoutState::Pending
    );
    release.notify_one();
    assert!(login.await.is_err());
    assert_eq!(
        fixture.auth.load().unwrap().unwrap().logout_state,
        LogoutState::LoggedOut
    );
    for call in held {
        let _ = call.await;
    }
    server.abort();
}

#[tokio::test]
async fn same_client_logout_cancels_its_login_after_ticket_and_real_http_started() {
    let (fixture, entered, release, server) = stalled_login_fixture().await;
    let client = fixture.client.clone();
    let login = tokio::spawn(async move {
        client
            .login(RuntimeLogin {
                login: "synthetic".into(),
                password: "synthetic".into(),
                device_name: "fixture".into(),
            })
            .await
    });
    tokio::time::timeout(Duration::from_secs(1), entered.notified())
        .await
        .unwrap();
    let issued = fixture.auth.load().unwrap().unwrap();
    assert_eq!(issued.auth_epoch, 1);
    let (old_stamp, _) = fixture
        .parent
        .logins
        .lock()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .clone();
    let own_id = fixture.client.pending_login.lock().unwrap().unwrap();
    assert!(
        matches!(
            fixture
                .client
                .request(
                    AuthRequestV1::Logout {
                        stamp: Some(old_stamp),
                        cancel_login_request: Some(own_id + 999)
                    },
                    Instant::now() + REQUEST_BUDGET
                )
                .await,
            Err(PrivateError::Cancelled)
        ),
        "unrelated request ID cannot authorize own-login exception"
    );
    assert_eq!(fixture.auth.load().unwrap().unwrap(), issued);
    let (old_stamp, _) = fixture
        .parent
        .logins
        .lock()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .clone();
    let (other_owner_socket, mut other_child_socket) = private_socketpair().unwrap();
    let other = RemoteOwner::new(
        other_owner_socket,
        LaunchBinding::fixture(
            RuntimeTarget {
                container_version: "0.2.16".into(),
                runtime_version: "0.2.16".into(),
                runtime_contract_version: 1,
                runtime_slot: RuntimeSlot::Stable,
            },
            "other-incarnation",
        ),
        RuntimeClientProfile {
            platform: Platform::Macos,
            platform_version: None,
            architecture: "aarch64".into(),
        },
    )
    .unwrap();
    let _other_service = other.serve(fixture.broker.clone()).unwrap();
    let deadline = Instant::now() + REQUEST_BUDGET;
    write_frame(
        &mut other_child_socket,
        FrameV1::new(
            1,
            MessageV1::Request(AuthRequestV1::Logout {
                stamp: Some(old_stamp),
                cancel_login_request: Some(own_id),
            }),
        ),
        deadline,
    )
    .await
    .unwrap();
    assert!(matches!(
        read_frame(&mut other_child_socket, deadline)
            .await
            .unwrap()
            .message,
        MessageV1::Response(AuthResponseV1::Error {
            error: PrivateError::Cancelled
        })
    ));
    assert_eq!(fixture.auth.load().unwrap().unwrap(), issued);
    assert!(
        fixture.client.logout().await.is_err(),
        "lost initial login has no remote proof yet"
    );
    let cancelled = fixture.auth.load().unwrap().unwrap();
    assert_eq!(
        cancelled.auth_epoch, 2,
        "same client's new logout must cancel its own issued login"
    );
    assert_eq!(cancelled.logout_state, LogoutState::Pending);
    assert!(fixture.tunnel.0.load(Ordering::SeqCst) >= 2);
    release.notify_one();
    assert!(login.await.unwrap().is_err());
    assert!(fixture.parent.logins.lock().unwrap().is_empty());
    assert!(fixture.client.pending_login.lock().unwrap().is_none());
    assert_eq!(
        fixture.auth.load().unwrap().unwrap().logout_state,
        LogoutState::LoggedOut
    );
    server.abort();
}

#[tokio::test]
async fn logout_then_login_refreshes_scope_before_reaching_http() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let router = axum::Router::new().fallback(move || {
        let counted = counted.clone();
        async move {
            counted.fetch_add(1, Ordering::SeqCst);
            axum::http::StatusCode::BAD_REQUEST
        }
    });
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let fixture = Fixture::new(api, false);
    fixture.client.state().await.unwrap();
    fixture.client.logout().await.unwrap();

    let result = fixture
        .client
        .login(RuntimeLogin {
            login: "synthetic".into(),
            password: "synthetic".into(),
            device_name: "fixture".into(),
        })
        .await;

    assert!(result.is_err());
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the next login must refresh the post-logout scope and reach HTTP"
    );
    server.abort();
}

async fn rejected_login_fixture(
    status: u16,
    code: &'static str,
    accept_retry: bool,
) -> (Fixture, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let router = axum::Router::new().route("/api/client/v1/auth/login", axum::routing::post(move || {
        let counted = counted.clone();
        async move {
            if counted.fetch_add(1, Ordering::SeqCst) > 0 && accept_retry {
                return (axum::http::StatusCode::OK, axum::Json(serde_json::json!({
                    "api_version":"1","request_id":"synthetic","token_type":"Bearer",
                    "access_token":"new-access","access_expires_in":900,"refresh_token":"new-refresh","refresh_expires_in":3600,
                    "access":{"state":"active","can_login":true,"can_connect":true,"expires_at":null},
                    "device":{"id":"device","name":"synthetic","platform":"macos","container_version":"0.2.16",
                    "runtime_version":"0.2.16","runtime_contract_version":1,"runtime_slot":"stable","session_generation":1}
                })));
            }
            (axum::http::StatusCode::from_u16(status).unwrap(), axum::Json(serde_json::json!({
                "request_id":"synthetic", "code":code,"message":"do-not-forward-panel-text"
            })))
        }
    }));
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (Fixture::new(api, false), calls, server)
}

fn password_login() -> RuntimeLogin {
    RuntimeLogin {
        login: "synthetic".into(),
        password: "synthetic".into(),
        device_name: "fixture".into(),
    }
}

#[tokio::test]
async fn private_login_preserves_safe_panel_rejection_codes() {
    for (status, code) in [
        (401, "invalid_credentials"),
        (403, "app_access_unavailable"),
        (409, "device_limit_reached"),
        (429, "login_rate_limited"),
        (422, "invalid_request"),
    ] {
        let (fixture, calls, server) = rejected_login_fixture(status, code, false).await;
        let result = fixture.client.login(password_login()).await;
        assert!(
            matches!(&result, Err(nelomai_client_core::CoreError::Api(nelomai_client_core::CoreApiError::Rejected { code: actual, message, .. }))
            if actual == code && !message.contains("do-not-forward-panel-text")),
            "{code}: {result:?}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        server.abort();
    }
}

#[tokio::test]
async fn failed_private_login_refreshes_scope_for_retry_without_bootstrap() {
    let (fixture, calls, server) = rejected_login_fixture(401, "invalid_credentials", false).await;
    assert!(fixture.client.login(password_login()).await.is_err());
    let mut corrected = password_login();
    corrected.login = "corrected".into();
    assert!(fixture.client.login(corrected).await.is_err());
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "retry must reach the panel with a fresh fence"
    );
    fixture.client.logout().await.unwrap();
    assert_eq!(
        fixture.broker.auth_state().await.unwrap(),
        crate::BrokerAuthState::LoggedOut
    );
    server.abort();
}

#[tokio::test]
async fn freed_device_slot_allows_private_login_without_restart() {
    let (fixture, calls, server) = rejected_login_fixture(409, "device_limit_reached", true).await;
    assert!(fixture.client.login(password_login()).await.is_err());
    assert_eq!(
        fixture.broker.auth_state().await.unwrap(),
        crate::BrokerAuthState::LoggedOut
    );
    let access = fixture.client.login(password_login()).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    fixture.child.check(&transport::scope(&access)).unwrap();
    assert_eq!(
        fixture.client.state().await.unwrap(),
        RuntimeAuthState::Active
    );
    server.abort();
}

#[tokio::test]
async fn retained_runtime_without_login_rejection_opt_in_gets_legacy_error() {
    let (fixture, _, server) = rejected_login_fixture(409, "device_limit_reached", false).await;
    let (stamp, _) = fixture.broker.observe_stamped().await.unwrap();
    let request: AuthRequestV1 = serde_json::from_value(serde_json::json!({
        "kind":"login", "stamp":stamp, "request":password_login()
    }))
    .unwrap();
    assert!(matches!(
        fixture
            .client
            .request(request, Instant::now() + REQUEST_BUDGET)
            .await,
        Err(PrivateError::Service)
    ));
    assert_eq!(
        fixture.broker.auth_state().await.unwrap(),
        crate::BrokerAuthState::LoggedOut
    );
    server.abort();
}

#[tokio::test]
async fn unknown_private_login_then_logout_can_reauthenticate_same_account() {
    let (fixture, calls, server) = rejected_login_fixture(502, "unknown_result", true).await;
    assert!(fixture.client.login(password_login()).await.is_err());
    assert_eq!(
        fixture.client.state().await.unwrap(),
        RuntimeAuthState::AuthenticationOutcomeUnknown
    );
    assert!(fixture.client.logout().await.is_err());
    // Like the user, explicitly return to Login after the failed logout.
    let access = fixture.client.login(password_login()).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    fixture.child.check(&transport::scope(&access)).unwrap();
    server.abort();
}

#[tokio::test]
async fn pre_logout_state_reply_cannot_restore_invalidated_cached_scope() {
    for (logout_reply_first, logout_fails) in
        [(false, false), (true, false), (false, true), (true, true)]
    {
        let stamp_fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), false);
        let (old_stamp, _) = stamp_fixture.broker.observe_stamped().await.unwrap();
        let new_stamp_fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), true);
        let (new_stamp, new_observation) =
            new_stamp_fixture.broker.observe_stamped().await.unwrap();
        let new_access = new_observation.access.unwrap();

        let root = tempfile::tempdir().unwrap();
        let legacy = StoredAuth::new_install();
        let paths = RuntimePaths::new(root.path(), RuntimeSlot::Stable, "0.2.16").unwrap();
        let store = ProtectedRuntimeStore::new(Record::default(), paths);
        let mut initial = RuntimeStateV1::import_legacy(
            &legacy,
            StoredSplitTunnelState::default(),
            store.paths(),
        );
        initial.cleanup_only = false;
        store.save(&initial).unwrap();
        let record = RuntimeRecordOwner::new(store);
        let stop = CoreLocalStop::new(Arc::new(Tunnel::default()));
        let child = Arc::new(ChildAdmission::new(
            "cache-race-child".into(),
            stop.runtime_writer_gates(),
            Arc::new(RuntimeRecordInventory::new(record, vec![])),
        ));
        let (mut owner_socket, child_socket) = private_socketpair().unwrap();
        let client = Arc::new(PrivateRuntimeAuthClient::new(
            child_socket,
            child.clone(),
            stop,
        ));
        let deadline = || Instant::now() + REQUEST_BUDGET;

        let initial_client = client.clone();
        let initial_state = tokio::spawn(async move { initial_client.state().await });
        let initial_request = read_frame(&mut owner_socket, deadline()).await.unwrap();
        assert!(matches!(
            initial_request.message,
            MessageV1::Request(AuthRequestV1::State)
        ));
        write_frame(
            &mut owner_socket,
            FrameV1::new(
                initial_request.id,
                MessageV1::Response(AuthResponseV1::State {
                    stamp: old_stamp.clone(),
                    state: RuntimeAuthState::LoggedOut,
                }),
            ),
            deadline(),
        )
        .await
        .unwrap();
        assert_eq!(
            initial_state.await.unwrap().unwrap(),
            RuntimeAuthState::LoggedOut
        );

        let delayed_client = client.clone();
        let delayed_state = tokio::spawn(async move { delayed_client.state().await });
        let delayed_request = read_frame(&mut owner_socket, deadline()).await.unwrap();
        assert!(matches!(
            delayed_request.message,
            MessageV1::Request(AuthRequestV1::State)
        ));

        let logout_client = client.clone();
        let logout = tokio::spawn(async move { logout_client.logout().await });
        let logout_request = read_frame(&mut owner_socket, deadline()).await.unwrap();
        assert!(matches!(
            logout_request.message,
            MessageV1::Request(AuthRequestV1::Logout { .. })
        ));
        write_frame(
            &mut owner_socket,
            FrameV1::new(logout_request.id, MessageV1::Response(AuthResponseV1::Done)),
            deadline(),
        )
        .await
        .unwrap();
        logout.await.unwrap().unwrap();

        write_frame(
            &mut owner_socket,
            FrameV1::new(
                delayed_request.id,
                MessageV1::Response(AuthResponseV1::State {
                    stamp: old_stamp.clone(),
                    state: RuntimeAuthState::LoggedOut,
                }),
            ),
            deadline(),
        )
        .await
        .unwrap();
        assert_eq!(
            delayed_state.await.unwrap().unwrap(),
            RuntimeAuthState::LoggedOut
        );

        let login_client = client.clone();
        let login = tokio::spawn(async move {
            login_client
                .login(RuntimeLogin {
                    login: "synthetic".into(),
                    password: "synthetic".into(),
                    device_name: "fixture".into(),
                })
                .await
        });
        let refresh_request = read_frame(&mut owner_socket, deadline()).await.unwrap();
        assert!(
            matches!(
                refresh_request.message,
                MessageV1::Request(AuthRequestV1::State)
            ),
            "a late pre-logout reply must not let login reuse the invalidated scope"
        );
        write_frame(
            &mut owner_socket,
            FrameV1::new(
                refresh_request.id,
                MessageV1::Response(AuthResponseV1::State {
                    stamp: old_stamp.clone(),
                    state: RuntimeAuthState::LoggedOut,
                }),
            ),
            deadline(),
        )
        .await
        .unwrap();
        let login_request = read_frame(&mut owner_socket, deadline()).await.unwrap();
        assert!(matches!(
            login_request.message,
            MessageV1::Request(AuthRequestV1::Login { .. })
        ));
        write_frame(
            &mut owner_socket,
            FrameV1::new(
                login_request.id,
                MessageV1::Response(AuthResponseV1::Error {
                    error: PrivateError::Cancelled,
                }),
            ),
            deadline(),
        )
        .await
        .unwrap();
        assert!(login.await.unwrap().is_err());

        let second_logout_client = client.clone();
        let second_logout = tokio::spawn(async move { second_logout_client.logout().await });
        let refreshed = read_frame(&mut owner_socket, deadline()).await.unwrap();
        assert!(
            matches!(refreshed.message, MessageV1::Request(AuthRequestV1::State)),
            "failed Login must invalidate its pre-issuance stamp before Logout"
        );
        write_frame(
            &mut owner_socket,
            FrameV1::new(
                refreshed.id,
                MessageV1::Response(AuthResponseV1::State {
                    stamp: old_stamp.clone(),
                    state: RuntimeAuthState::LoggedOut,
                }),
            ),
            deadline(),
        )
        .await
        .unwrap();
        let second_logout_request = read_frame(&mut owner_socket, deadline()).await.unwrap();
        assert!(matches!(
            second_logout_request.message,
            MessageV1::Request(AuthRequestV1::Logout { .. })
        ));

        let concurrent_login_client = client.clone();
        let concurrent_login = tokio::spawn(async move {
            concurrent_login_client
                .login(RuntimeLogin {
                    login: "synthetic".into(),
                    password: "synthetic".into(),
                    device_name: "fixture".into(),
                })
                .await
        });
        let concurrent_login_request = read_frame(&mut owner_socket, deadline()).await.unwrap();
        assert!(matches!(
            concurrent_login_request.message,
            MessageV1::Request(AuthRequestV1::Login { .. })
        ));
        let new_scope = transport::scope(&new_access);
        let lease = child
            .prepare(concurrent_login_request.id, "cache-race-child", deadline())
            .await
            .unwrap();
        child.commit(&lease, &new_scope).unwrap();
        child.grant(&lease, &new_scope).unwrap();
        let logout_response = || {
            if logout_fails {
                AuthResponseV1::Error {
                    error: PrivateError::Service,
                }
            } else {
                AuthResponseV1::Done
            }
        };
        if logout_reply_first {
            write_frame(
                &mut owner_socket,
                FrameV1::new(
                    second_logout_request.id,
                    MessageV1::Response(logout_response()),
                ),
                deadline(),
            )
            .await
            .unwrap();
            while !second_logout.is_finished() {
                tokio::task::yield_now().await;
            }
        }
        write_frame(
            &mut owner_socket,
            FrameV1::new(
                concurrent_login_request.id,
                MessageV1::Response(AuthResponseV1::Access {
                    stamp: new_stamp,
                    access: new_access.clone(),
                }),
            ),
            deadline(),
        )
        .await
        .unwrap();
        assert_eq!(concurrent_login.await.unwrap().unwrap(), new_access);

        if !logout_reply_first {
            write_frame(
                &mut owner_socket,
                FrameV1::new(
                    second_logout_request.id,
                    MessageV1::Response(logout_response()),
                ),
                deadline(),
            )
            .await
            .unwrap();
        }
        assert_eq!(second_logout.await.unwrap().is_err(), logout_fails);

        let next_login_client = client.clone();
        let next_login = tokio::spawn(async move {
            next_login_client
                .login(RuntimeLogin {
                    login: "synthetic".into(),
                    password: "synthetic".into(),
                    device_name: "fixture".into(),
                })
                .await
        });
        let next_login_request = read_frame(&mut owner_socket, deadline()).await.unwrap();
        assert!(
            matches!(
                next_login_request.message,
                MessageV1::Request(AuthRequestV1::Login { .. })
            ),
            "late logout completion must not clear a newer login scope"
        );
        write_frame(
            &mut owner_socket,
            FrameV1::new(
                next_login_request.id,
                MessageV1::Response(AuthResponseV1::Error {
                    error: PrivateError::Cancelled,
                }),
            ),
            deadline(),
        )
        .await
        .unwrap();
        assert!(next_login.await.unwrap().is_err());
    }
}

#[tokio::test]
async fn old_logout_cannot_reuse_completed_login_ticket_or_new_state_sync() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let router = axum::Router::new().route("/api/client/v1/auth/login", axum::routing::post(|| async {
        axum::Json(serde_json::json!({"api_version":"1","request_id":"synthetic","token_type":"Bearer","access_token":"new-access","access_expires_in":900,"refresh_token":"new-refresh","refresh_expires_in":3600,"access":{"state":"active","can_login":true,"can_connect":true,"expires_at":null},"device":{"id":"device","name":"synthetic","platform":"macos","container_version":"0.2.16","runtime_version":"0.2.16","runtime_contract_version":1,"runtime_slot":"stable","session_generation":1}}))
    }));
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let fixture = Fixture::new(api, false);
    let (old, _) = fixture.broker.observe_stamped().await.unwrap();
    fixture.client.state().await.unwrap();
    let access = fixture
        .client
        .login(RuntimeLogin {
            login: "synthetic".into(),
            password: "synthetic".into(),
            device_name: "fixture".into(),
        })
        .await
        .unwrap();
    assert!(fixture.parent.logins.lock().unwrap().is_empty());
    assert!(fixture.client.pending_login.lock().unwrap().is_none());
    assert_eq!(
        fixture.client.state().await.unwrap(),
        RuntimeAuthState::Active
    );
    let saved = fixture.auth.load().unwrap();
    assert!(matches!(
        fixture
            .client
            .request(
                AuthRequestV1::Logout {
                    stamp: Some(old),
                    cancel_login_request: Some(2)
                },
                Instant::now() + REQUEST_BUDGET
            )
            .await,
        Err(PrivateError::Cancelled)
    ));
    assert_eq!(fixture.auth.load().unwrap(), saved);
    fixture.child.check(&transport::scope(&access)).unwrap();
    assert_eq!(fixture.client.access(None).await.unwrap(), access);
    server.abort();
}

#[tokio::test]
async fn remote_logout_and_stop_work_while_real_child_writer_blocks_login() {
    let root = tempfile::tempdir().unwrap();
    let auth = Arc::new(ProtectedAuthStore::new(Record::default()));
    let legacy = StoredAuth::new_install();
    auth.save(&AuthStoreV1::from_legacy(&legacy)).unwrap();
    let paths = RuntimePaths::new(root.path(), RuntimeSlot::Stable, "0.2.16").unwrap();
    let store = ProtectedRuntimeStore::new(Record::default(), paths);
    let mut initial =
        RuntimeStateV1::import_legacy(&legacy, StoredSplitTunnelState::default(), store.paths());
    initial.cleanup_only = false;
    store.save(&initial).unwrap();
    let record = RuntimeRecordOwner::new(store);
    let tunnel = Arc::new(Tunnel::default());
    let stop = CoreLocalStop::new(tunnel.clone());
    let writers = stop.runtime_writer_gates();
    let child = Arc::new(ChildAdmission::new(
        "fixture-child".into(),
        writers.clone(),
        record.clone(),
    ));
    let (parent_socket, child_socket) = private_socketpair().unwrap();
    let binding = LaunchBinding::fixture(
        RuntimeTarget {
            container_version: "0.2.16".into(),
            runtime_version: "0.2.16".into(),
            runtime_contract_version: 1,
            runtime_slot: RuntimeSlot::Stable,
        },
        "fixture-child",
    );
    let parent = RemoteOwner::new(
        parent_socket,
        binding,
        RuntimeClientProfile {
            platform: Platform::Macos,
            platform_version: None,
            architecture: "aarch64".into(),
        },
    )
    .unwrap();
    let broker = Arc::new(
        AuthBroker::new(
            ClientApi::new("http://127.0.0.1:9").unwrap(),
            auth.clone(),
            parent.clone(),
        )
        .unwrap(),
    );
    let service = parent.serve(broker.clone()).unwrap();
    let client = Arc::new(PrivateRuntimeAuthClient::new(
        child_socket,
        child.clone(),
        stop,
    ));
    client.state().await.unwrap();
    let gate = writers.lifecycle();
    let held = gate.lock().await;
    let login_client = client.clone();
    let login = tokio::spawn(async move {
        login_client
            .login(RuntimeLogin {
                login: "synthetic".into(),
                password: "synthetic".into(),
                device_name: "fixture".into(),
            })
            .await
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    client.logout().await.unwrap();
    assert!(tunnel.0.load(Ordering::SeqCst) > 0);
    assert!(tokio::time::timeout(Duration::from_millis(500), login)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    assert_eq!(
        auth.load().unwrap().unwrap().logout_state,
        LogoutState::LoggedOut
    );
    assert_eq!(record.operational().load().unwrap().unwrap(), initial);
    drop(held);
    drop(service);
    drop(client);
}

#[test]
fn private_child_process_control_fixture() {
    if std::env::var("NELOMAI_PRIVATE_TEST_CHILD").as_deref() != Ok("1") {
        return;
    }
    use std::os::fd::BorrowedFd;
    // Fixture contract: the parent's pre_exec transfers only its socket to fd3.
    let fd = unsafe { BorrowedFd::borrow_raw(3) }
        .try_clone_to_owned()
        .unwrap();
    unsafe {
        libc::close(3);
    }
    let stream = std::os::unix::net::UnixStream::from(fd);
    stream.set_nonblocking(true).unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let root = tempfile::tempdir().unwrap();
            let paths = RuntimePaths::new(root.path(), RuntimeSlot::Stable, "0.2.16").unwrap();
            let record = ProtectedRuntimeStore::new(Record::default(), paths);
            let mut value = RuntimeStateV1::import_legacy(
                &StoredAuth::new_install(),
                StoredSplitTunnelState::default(),
                record.paths(),
            );
            value.cleanup_only = false;
            record.save(&value).unwrap();
            let record = RuntimeRecordOwner::new(record);
            let stop = CoreLocalStop::new(Arc::new(Tunnel::default()));
            let child = Arc::new(ChildAdmission::new(
                "process-fixture".into(),
                stop.runtime_writer_gates(),
                record,
            ));
            let client = PrivateRuntimeAuthClient::new(
                tokio::net::UnixStream::from_std(stream).unwrap(),
                child,
                stop,
            );
            assert_eq!(
                client
                    .login(RuntimeLogin {
                        login: "synthetic".into(),
                        password: "synthetic".into(),
                        device_name: "child".into()
                    })
                    .await
                    .unwrap()
                    .access_token(),
                "child-access"
            );
            client.logout().await.unwrap();
        });
}

#[tokio::test]
async fn eof_at_each_child_admission_stage_closes_latch_releases_guards_and_stops() {
    for phase in 0..3 {
        let root = tempfile::tempdir().unwrap();
        let paths = RuntimePaths::new(root.path(), RuntimeSlot::Stable, "0.2.16").unwrap();
        let store = ProtectedRuntimeStore::new(Record::default(), paths);
        let mut value = RuntimeStateV1::import_legacy(
            &StoredAuth::new_install(),
            StoredSplitTunnelState::default(),
            store.paths(),
        );
        value.cleanup_only = false;
        store.save(&value).unwrap();
        let record = RuntimeRecordOwner::new(store);
        let tunnel = Arc::new(Tunnel::default());
        let stop = CoreLocalStop::new(tunnel.clone());
        let writers = stop.runtime_writer_gates();
        let child = Arc::new(ChildAdmission::new(
            "raw-child".into(),
            writers.clone(),
            record.clone(),
        ));
        let (mut owner_socket, child_socket) = private_socketpair().unwrap();
        let _client = PrivateRuntimeAuthClient::new(child_socket, child.clone(), stop);
        let deadline = Instant::now() + REQUEST_BUDGET;
        let expected = RuntimeAuthScope {
            auth_epoch: 1,
            family: "synthetic".into(),
            identity: RuntimeTarget {
                container_version: "0.2.16".into(),
                runtime_version: "0.2.16".into(),
                runtime_contract_version: 1,
                runtime_slot: RuntimeSlot::Stable,
            }
            .identity(Some(1))
            .unwrap(),
        };
        if phase > 0 {
            write_frame(
                &mut owner_socket,
                FrameV1::new(
                    1,
                    MessageV1::Control(ControlV1::Prepare {
                        incarnation: "raw-child".into(),
                    }),
                ),
                deadline,
            )
            .await
            .unwrap();
            let MessageV1::Ack(ControlAckV1::Prepared { lease }) =
                read_frame(&mut owner_socket, deadline)
                    .await
                    .unwrap()
                    .message
            else {
                panic!("actual child lease expected");
            };
            assert!(writers.lifecycle().try_lock().is_err());
            if phase > 1 {
                write_frame(
                    &mut owner_socket,
                    FrameV1::new(
                        2,
                        MessageV1::Control(ControlV1::CommitAdmission {
                            lease,
                            scope: expected.clone(),
                        }),
                    ),
                    deadline,
                )
                .await
                .unwrap();
                assert!(matches!(
                    read_frame(&mut owner_socket, deadline)
                        .await
                        .unwrap()
                        .message,
                    MessageV1::Ack(ControlAckV1::Committed)
                ));
            }
        }
        drop(owner_socket);
        tokio::time::timeout(Duration::from_secs(1), async {
            while tunnel.0.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(writers.lifecycle().try_lock().is_ok());
        assert!(child.check(&expected).is_err());
        assert_eq!(
            record
                .operational()
                .load()
                .unwrap()
                .unwrap()
                .auth_scope
                .is_some(),
            phase == 2,
            "EOF must preserve committed cleanup provenance"
        );
    }
}

#[tokio::test]
async fn prepared_ack_cannot_substitute_another_request_lease() {
    let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), true);
    let (parent, mut peer) = private_socketpair().unwrap();
    let owner = RemoteOwner::new(
        parent,
        LaunchBinding::fixture(
            RuntimeTarget {
                container_version: "0.2.16".into(),
                runtime_version: "0.2.16".into(),
                runtime_contract_version: 1,
                runtime_slot: RuntimeSlot::Stable,
            },
            "ack-fixture",
        ),
        RuntimeClientProfile {
            platform: Platform::Macos,
            platform_version: None,
            architecture: "aarch64".into(),
        },
    )
    .unwrap();
    let _service = owner.serve(fixture.broker.clone()).unwrap();
    let broker = fixture.broker.clone();
    let admission = tokio::spawn(async move { owner.admit_empty_current(&broker).await });
    let deadline = Instant::now() + REQUEST_BUDGET;
    let prepare = read_frame(&mut peer, deadline).await.unwrap();
    write_frame(
        &mut peer,
        FrameV1::new(
            prepare.id,
            MessageV1::Ack(ControlAckV1::Prepared {
                lease: PreparedLease {
                    incarnation: "ack-fixture".into(),
                    request: prepare.id + 1,
                    cancel_generation: 0,
                },
            }),
        ),
        deadline,
    )
    .await
    .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_millis(100), admission)
            .await
            .expect("wrong request lease must reject before Commit")
            .unwrap(),
        Err(PrivateError::Protocol)
    );
}

#[tokio::test(start_paused = true)]
async fn owner_control_timeout_at_prepare_or_commit_keeps_one_budget_and_closes_peer() {
    for acknowledge_prepare in [false, true] {
        let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), true);
        let (parent, mut peer) = private_socketpair().unwrap();
        let owner = RemoteOwner::new(
            parent,
            LaunchBinding::fixture(
                RuntimeTarget {
                    container_version: "0.2.16".into(),
                    runtime_version: "0.2.16".into(),
                    runtime_contract_version: 1,
                    runtime_slot: RuntimeSlot::Stable,
                },
                "timeout-fixture",
            ),
            RuntimeClientProfile {
                platform: Platform::Macos,
                platform_version: None,
                architecture: "aarch64".into(),
            },
        )
        .unwrap();
        let _service = owner.serve(fixture.broker.clone()).unwrap();
        let broker = fixture.broker.clone();
        let started = Instant::now();
        let admission = tokio::spawn(async move { owner.admit_empty_current(&broker).await });
        let check = read_frame(&mut peer, started + REQUEST_BUDGET)
            .await
            .unwrap();
        assert!(matches!(
            check.message,
            MessageV1::Control(ControlV1::CheckScope { .. })
        ));
        write_frame(
            &mut peer,
            FrameV1::new(
                check.id,
                MessageV1::Ack(ControlAckV1::Error {
                    error: PrivateError::RecoveryRequired,
                }),
            ),
            started + REQUEST_BUDGET,
        )
        .await
        .unwrap();
        let prepare = read_frame(&mut peer, started + REQUEST_BUDGET)
            .await
            .unwrap();
        assert!(matches!(
            prepare.message,
            MessageV1::Control(ControlV1::Prepare { .. })
        ));
        if acknowledge_prepare {
            tokio::time::advance(Duration::from_secs(6)).await;
            write_frame(
                &mut peer,
                FrameV1::new(
                    prepare.id,
                    MessageV1::Ack(ControlAckV1::Prepared {
                        lease: PreparedLease {
                            incarnation: "timeout-fixture".into(),
                            request: prepare.id,
                            cancel_generation: 0,
                        },
                    }),
                ),
                started + REQUEST_BUDGET,
            )
            .await
            .unwrap();
            assert!(matches!(
                read_frame(&mut peer, started + REQUEST_BUDGET)
                    .await
                    .unwrap()
                    .message,
                MessageV1::Control(ControlV1::CommitAdmission { .. })
            ));
        }
        assert_eq!(admission.await.unwrap(), Err(PrivateError::Timeout));
        assert_eq!(started.elapsed(), REQUEST_BUDGET);
        assert!(read_frame(&mut peer, Instant::now() + REQUEST_BUDGET)
            .await
            .is_err());
    }
}

#[tokio::test]
async fn inherited_socket_drives_auth_and_actual_record_in_separate_child_process() {
    use std::os::{fd::AsRawFd, unix::process::CommandExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let router = axum::Router::new()
        .route("/api/client/v1/auth/login", axum::routing::post(|| async { axum::Json(serde_json::json!({"api_version":"1","request_id":"synthetic","token_type":"Bearer","access_token":"child-access","access_expires_in":900,"refresh_token":"child-refresh","refresh_expires_in":3600,"access":{"state":"active","can_login":true,"can_connect":true,"expires_at":null},"device":{"id":"device","name":"synthetic","platform":"macos","container_version":"0.2.16","runtime_version":"0.2.16","runtime_contract_version":1,"runtime_slot":"stable","session_generation":1}})) }))
        .route("/api/client/v1/auth/logout-runtime", axum::routing::post(|| async { axum::Json(serde_json::json!({"api_version":"1","request_id":"synthetic","code":"session_revoked_cleanup_accepted"})) }));
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let (parent, child) = private_socketpair().unwrap();
    assert_ne!(
        unsafe { libc::fcntl(parent.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
        0
    );
    assert_ne!(
        unsafe { libc::fcntl(child.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
        0
    );
    let child = child.into_std().unwrap();
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "ipc::tests::private_child_process_control_fixture",
            "--nocapture",
        ])
        .env("NELOMAI_PRIVATE_TEST_CHILD", "1")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    unsafe {
        command.pre_exec(move || {
            if libc::dup2(child.as_raw_fd(), 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut process = command.spawn().unwrap();
    drop(command);
    let owner = RemoteOwner::new(
        parent,
        LaunchBinding::fixture(
            RuntimeTarget {
                container_version: "0.2.16".into(),
                runtime_version: "0.2.16".into(),
                runtime_contract_version: 1,
                runtime_slot: RuntimeSlot::Stable,
            },
            "process-fixture",
        ),
        RuntimeClientProfile {
            platform: Platform::Macos,
            platform_version: None,
            architecture: "aarch64".into(),
        },
    )
    .unwrap();
    let auth = Arc::new(ProtectedAuthStore::new(Record::default()));
    auth.save(&AuthStoreV1::from_legacy(&StoredAuth::new_install()))
        .unwrap();
    let broker = Arc::new(AuthBroker::new(api, auth.clone(), owner.clone()).unwrap());
    let _service = owner.serve(broker).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            if let Some(status) = process.try_wait().unwrap() {
                break status;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    if result.is_err() {
        process.kill().unwrap();
        process.wait().unwrap();
    }
    assert!(result.unwrap().success());
    assert_eq!(
        auth.load().unwrap().unwrap().logout_state,
        LogoutState::LoggedOut
    );
    server.abort();
}

#[tokio::test]
async fn nlm092_delayed_access_does_not_abort_background_recovery() {
    // Success, known refusal (fallback permitted), and unknown issuance
    // (must stay fenced) all survive rejection of the concurrent old reply.
    for outcome in ["success", "refused", "unknown"] {
        let native: Arc<dyn PrivateBackgroundDispatcher> = match outcome {
            "success" => Arc::new(Recover(AtomicUsize::new(0))),
            _ => Arc::new(RefuseRecovery(outcome == "unknown")),
        };
        let pause = Arc::new(AdmissionPause {
            after_commit: false,
            delay_access: true,
            scope_delay: Duration::ZERO,
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
            grants: AtomicUsize::new(0),
        });
        let fixture = Fixture::with_pause(
            ClientApi::new("http://127.0.0.1:9").unwrap(),
            true,
            Some(native),
            Some(pause.clone()),
        );
        let mut original = fixture.auth.load().unwrap().unwrap();
        original.broker.as_mut().unwrap().confirmed_device_id = Some("device".into());
        fixture.auth.save(&original).unwrap();
        fixture
            .parent
            .admit_empty_current(&fixture.broker)
            .await
            .unwrap();
        fixture.client.state().await.unwrap();
        let client = fixture.client.clone();
        let access = tokio::spawn(async move { client.access(None).await });
        tokio::time::timeout(Duration::from_secs(1), pause.entered.notified())
            .await
            .unwrap();
        let recovery = fixture.client.background(BackgroundAction::Recover).await;
        assert!(
            matches!(
                access.await.unwrap(),
                Err(nelomai_client_core::CoreError::AuthRecoveryRequired)
            ),
            "old access must be rejected without closing the channel: {outcome}"
        );
        assert!(!fixture.client.is_channel_closed(), "{outcome}");
        assert!(fixture.parent.is_connected(), "{outcome}");
        let current = fixture.client.access(None).await;
        match outcome {
            "success" => {
                assert!(
                    matches!(recovery, Ok(AuthResponseV1::Access { .. })),
                    "{recovery:?}"
                );
                assert_eq!(current.unwrap().access_token(), "recovered-access");
            }
            "refused" => {
                assert!(matches!(recovery, Err(PrivateError::RecoveryRequired)));
                assert_eq!(current.unwrap().access_token(), "synthetic-access");
            }
            _ => {
                assert!(matches!(recovery, Err(PrivateError::RecoveryRequired)));
                assert!(current.is_err());
                assert_eq!(
                    fixture.client.state().await.unwrap(),
                    RuntimeAuthState::RecoveryRequired
                );
                assert!(fixture
                    .auth
                    .load()
                    .unwrap()
                    .unwrap()
                    .broker
                    .unwrap()
                    .pending_recovery
                    .is_some());
                assert_eq!(
                    fixture.auth.load().unwrap().unwrap().refresh_token,
                    original.refresh_token
                );
                assert!(fixture.client.check_start_barrier().is_err());
            }
        }
        assert!(
            !fixture.client.is_channel_closed(),
            "channel also survives subsequent requests"
        );
    }
}

#[tokio::test]
async fn nlm092_rejected_access_preserves_admission_and_protocol_fences() {
    for case in [
        "revoke",
        "foreign_scope",
        "stamp_mismatch",
        "unknown_id",
        "duplicate",
    ] {
        let fixture = Fixture::new(ClientApi::new("http://127.0.0.1:9").unwrap(), true);
        let access = fixture.broker.access_token(None).await.unwrap();
        let scope = transport::scope(&access);
        let child = Arc::new(ChildAdmission::new(
            "access-fences".into(),
            fixture.local.runtime_writer_gates(),
            fixture.record.clone(),
        ));
        let deadline = Instant::now() + REQUEST_BUDGET;
        let lease = child.prepare(1, "access-fences", deadline).await.unwrap();
        child.commit(&lease, &scope).unwrap();
        child.grant(&lease, &scope).unwrap();
        let (mut peer, socket) = private_socketpair().unwrap();
        let client = Arc::new(PrivateRuntimeAuthClient::new(
            socket,
            child.clone(),
            fixture.local.clone(),
        ));
        let old_stamp = ScopeStamp::from_access(&access);
        let request_client = client.clone();
        let stamp = old_stamp.clone();
        let request = tokio::spawn(async move {
            request_client
                .request(
                    AuthRequestV1::AccessToken {
                        stamp: Some(stamp),
                        stale: None,
                    },
                    deadline,
                )
                .await
        });
        let sent = read_frame(&mut peer, deadline).await.unwrap();
        if case != "foreign_scope" {
            // A rejected reply must not reopen admission or erase logout history.
            write_frame(
                &mut peer,
                FrameV1::new(900, MessageV1::Control(ControlV1::Revoke)),
                deadline,
            )
            .await
            .unwrap();
        }
        let foreign = AccessSnapshot::new(
            "synthetic-foreign".into(),
            access.identity().clone(),
            access.auth_epoch(),
            "another-family".into(),
        )
        .unwrap();
        let reply_access = if matches!(case, "foreign_scope" | "stamp_mismatch") {
            foreign
        } else {
            access.clone()
        };
        let stamp = if case == "stamp_mismatch" {
            old_stamp
        } else {
            ScopeStamp::from_access(&reply_access)
        };
        let id = if case == "unknown_id" {
            sent.id + 1
        } else {
            sent.id
        };
        write_frame(
            &mut peer,
            FrameV1::new(
                id,
                MessageV1::Response(AuthResponseV1::Access {
                    stamp,
                    access: reply_access,
                }),
            ),
            deadline,
        )
        .await
        .unwrap();
        let result = request.await.unwrap();
        if matches!(case, "stamp_mismatch" | "unknown_id") {
            assert!(result.is_err(), "{case}");
            assert!(
                client.is_channel_closed(),
                "protocol error must still close channel: {case}"
            );
            continue;
        }
        assert!(
            matches!(result, Err(PrivateError::RecoveryRequired)),
            "{case}: {result:?}"
        );
        assert!(!client.is_channel_closed(), "{case}");
        if case == "foreign_scope" {
            child.check(&scope).unwrap(); // Failed foreign response cannot alter current admission.
        } else {
            assert!(child.check(&scope).is_err());
        }
        if case == "duplicate" {
            write_frame(
                &mut peer,
                FrameV1::new(
                    sent.id,
                    MessageV1::Response(AuthResponseV1::Access {
                        stamp: ScopeStamp::from_access(&access),
                        access,
                    }),
                ),
                deadline,
            )
            .await
            .unwrap();
            tokio::time::timeout(Duration::from_secs(1), client.wait_for_channel_close())
                .await
                .unwrap();
            assert!(client.is_channel_closed());
        } else {
            // Rejection completed just that request; another RPC remains usable.
            let state_client = client.clone();
            let state = tokio::spawn(async move { state_client.state().await });
            let query = read_frame(&mut peer, deadline).await.unwrap();
            write_frame(
                &mut peer,
                FrameV1::new(
                    query.id,
                    MessageV1::Response(AuthResponseV1::State {
                        stamp: ScopeStamp::from_access(&access),
                        state: RuntimeAuthState::LoggedOut,
                    }),
                ),
                deadline,
            )
            .await
            .unwrap();
            assert_eq!(state.await.unwrap().unwrap(), RuntimeAuthState::LoggedOut);
            assert!(!client.is_channel_closed());
        }
    }
}

#[tokio::test]
async fn slow_login_returns_before_ipc_deadline_without_losing_uncertain_ticket() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let router = axum::Router::new().route(
        "/api/client/v1/auth/login",
        axum::routing::post(move || {
            let counted = counted.clone();
            async move {
                if counted.fetch_add(1, Ordering::SeqCst) == 0 {
                    tokio::time::sleep(REQUEST_BUDGET * 2).await;
                }
                (
                    axum::http::StatusCode::UNAUTHORIZED,
                    axum::Json(serde_json::json!({
                        "request_id":"synthetic", "code":"invalid_credentials", "message":"rejected"
                    })),
                )
            }
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let fixture = Fixture::new(api, false);
    let started = Instant::now();
    assert!(matches!(
        fixture.client.login(password_login()).await,
        Err(nelomai_client_core::CoreError::Api(
            nelomai_client_core::CoreApiError::Retryable
        ))
    ));
    assert!(
        !fixture.client.is_channel_closed(),
        "a slow HTTP Login must return an error before the IPC channel expires"
    );
    assert!(started.elapsed() < REQUEST_BUDGET - Duration::from_millis(500));
    assert_eq!(
        fixture.client.state().await.unwrap(),
        RuntimeAuthState::AuthenticationOutcomeUnknown
    );
    let uncertain = fixture.auth.load().unwrap().unwrap();
    assert!(uncertain.broker.as_ref().unwrap().pending_request.is_some());
    assert!(fixture.client.check_start_barrier().is_err());
    let mut foreign = password_login();
    foreign.login = "different-account".into();
    assert!(fixture.client.login(foreign).await.is_err());
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "unknown Login fences other accounts"
    );
    assert!(fixture.client.login(password_login()).await.is_err());
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "explicit same-account retry reaches HTTP"
    );
    assert!(!fixture.client.is_channel_closed());
    assert!(fixture.client.check_start_barrier().is_err());
    server.abort();
}

#[tokio::test]
async fn durable_logout_cancels_old_native_wait_before_runtime_cleanup() {
    for recover in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let router = axum::Router::new().route("/api/client/v1/auth/logout-runtime", axum::routing::post(|| async {
            axum::Json(serde_json::json!({"code":"session_revoked_cleanup_accepted","cleanup_reconcile_operation_id":"11111111-1111-4111-8111-111111111111"}))
        }));
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let fixture = Fixture::new(api, true);
        let mut auth = fixture.auth.load().unwrap().unwrap();
        auth.broker.as_mut().unwrap().confirmed_device_id = Some("device".into());
        fixture.auth.save(&auth).unwrap();
        let entered = Arc::new(tokio::sync::Notify::new());
        let incoming = entered.clone();
        let broker = fixture.broker.clone();
        let pending = tokio::spawn(async move {
            broker
                .native_auth(
                    |_| Ok(()),
                    move |_| async move {
                        incoming.notify_one();
                        std::future::pending().await
                    },
                    recover,
                )
                .await
        });
        entered.notified().await;
        fixture.client.logout().await.unwrap();
        let receipt = fixture
            .broker
            .completed_runtime_logout()
            .await
            .unwrap()
            .unwrap();
        let cleanup = tokio::time::timeout(
            Duration::from_millis(200),
            fixture.broker.stop_runtime_logout_cleanup(&receipt, None),
        )
        .await;
        assert!(
            matches!(cleanup, Ok(Ok(()))),
            "revoked native wait held issuance through post-Logout cleanup: recover={recover}"
        );
        assert!(matches!(
            pending.await.unwrap(),
            Err(crate::BrokerError::Cancelled)
        ));
        assert_eq!(
            fixture.broker.auth_state().await.unwrap(),
            crate::BrokerAuthState::LoggedOut
        );
        assert!(fixture
            .auth
            .load()
            .unwrap()
            .unwrap()
            .broker
            .unwrap()
            .pending_recovery
            .is_none());
        assert!(fixture.client.check_start_barrier().is_err());
        server.abort();
    }
}
