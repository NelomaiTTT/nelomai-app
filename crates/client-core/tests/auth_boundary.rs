use async_trait::async_trait;
use nelomai_client_api::{AccessSnapshot, RuntimeAuthState, RuntimeLogin};
use nelomai_client_core::{ClientCore, CoreError, CoreLocalStop, NoopLogger, RuntimeAuthProvider};
use nelomai_client_storage::{
    RuntimePaths, RuntimeStateStore, RuntimeStateV1, StorageError, StoredSplitTunnelState,
};
use nelomai_client_tunnel::{TunnelController, TunnelError, TunnelStartRequest, TunnelStatus};
use nelomai_contracts::{RuntimeIdentity, RuntimeSlot};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};

struct ReadOnlyRuntime(RuntimePaths);
impl RuntimeStateStore for ReadOnlyRuntime {
    fn paths(&self) -> &RuntimePaths {
        &self.0
    }
    fn load(&self) -> Result<Option<RuntimeStateV1>, StorageError> {
        Ok(Some(RuntimeStateV1 {
            schema_version: 1,
            slot: RuntimeSlot::Stable,
            runtime_version: "0.2.16".into(),
            cleanup_only: false,
            auth_scope: None,
            desktop_redundancy: None,
            saved_connection: None,
            pinned_connection: None,
            pending_start: None,
            pending_stalled_stop: None,
            pending_compensation_stop: None,
            compatibility: None,
            applied_split_tunnel: StoredSplitTunnelState::default(),
        }))
    }
    fn save(&self, _: &RuntimeStateV1) -> Result<(), StorageError> {
        panic!("access-only requests cannot write runtime or auth state")
    }
}
struct StoppedTunnel;

struct CleanupOnlyRuntime(ReadOnlyRuntime);
impl RuntimeStateStore for CleanupOnlyRuntime {
    fn paths(&self) -> &RuntimePaths {
        self.0.paths()
    }
    fn load(&self) -> Result<Option<RuntimeStateV1>, StorageError> {
        let mut state = self.0.load()?.unwrap();
        state.cleanup_only = true;
        Ok(Some(state))
    }
    fn save(&self, _: &RuntimeStateV1) -> Result<(), StorageError> {
        panic!("admission rejection must not write storage")
    }
}

struct RunningTunnel;
#[async_trait]
impl TunnelController for RunningTunnel {
    async fn start(&self, _: TunnelStartRequest) -> Result<(), TunnelError> {
        panic!("read must not start")
    }
    async fn stop(&self) -> Result<(), TunnelError> {
        Ok(())
    }
    async fn status(&self) -> Result<TunnelStatus, TunnelError> {
        Ok(TunnelStatus::Running)
    }
}

#[tokio::test]
async fn foreground_cleanup_only_cannot_adopt_running_native_owner() {
    let local = CoreLocalStop::new(Arc::new(RunningTunnel));
    local.stop_local_for_transition().await.unwrap();
    let provider = Arc::new(Provider(AtomicUsize::new(0)));
    let core = ClientCore::new(
        Arc::new(nelomai_client_api::ClientApi::new("http://127.0.0.1:9").unwrap()),
        Arc::new(CleanupOnlyRuntime(ReadOnlyRuntime(
            RuntimePaths::new(
                "/synthetic-no-filesystem-access",
                RuntimeSlot::Stable,
                "0.2.16",
            )
            .unwrap(),
        ))),
        provider.clone(),
        local,
        Arc::new(NoopLogger),
    );
    let observation = core.begin_foreground_observation().await;
    assert_eq!(
        core.foreground_state(
            observation,
            Some(nelomai_client_core::NativeConnectionIntent {
                generation: 1,
                desired_active: true,
            })
        )
        .await
        .phase,
        nelomai_client_core::Phase::Ready
    );
    assert_eq!(
        core.reconcile_external_tunnel_state().await.phase,
        nelomai_client_core::Phase::Ready
    );
    assert_eq!(provider.0.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn cleanup_only_admission_requires_recovery_without_access_or_storage_writes() {
    let provider = Arc::new(Provider(AtomicUsize::new(0)));
    let core = ClientCore::new(
        Arc::new(nelomai_client_api::ClientApi::new("http://127.0.0.1:9").unwrap()),
        Arc::new(CleanupOnlyRuntime(ReadOnlyRuntime(
            RuntimePaths::new(
                "/synthetic-no-filesystem-access",
                RuntimeSlot::Stable,
                "0.2.16",
            )
            .unwrap(),
        ))),
        provider.clone(),
        CoreLocalStop::new(Arc::new(StoppedTunnel)),
        Arc::new(NoopLogger),
    );
    assert!(matches!(
        core.access_snapshot().await,
        Err(CoreError::AuthRecoveryRequired)
    ));
    assert_eq!(provider.0.load(Ordering::SeqCst), 0);
}
#[async_trait]
impl TunnelController for StoppedTunnel {
    async fn start(&self, _: TunnelStartRequest) -> Result<(), TunnelError> {
        Ok(())
    }
    async fn stop(&self) -> Result<(), TunnelError> {
        Ok(())
    }
    async fn status(&self) -> Result<TunnelStatus, TunnelError> {
        Ok(TunnelStatus::Stopped)
    }
}

struct Provider(AtomicUsize);

struct DisconnectingProvider {
    closed: AtomicBool,
}
#[async_trait]
impl RuntimeAuthProvider for DisconnectingProvider {
    fn is_channel_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
    async fn state(&self) -> Result<RuntimeAuthState, CoreError> {
        if self.is_channel_closed() {
            // A closed owner cannot service another auth RPC.
            std::future::pending().await
        } else {
            Ok(RuntimeAuthState::Active)
        }
    }
    async fn login(&self, _: RuntimeLogin) -> Result<AccessSnapshot, CoreError> {
        panic!("presentation cannot log in")
    }
    async fn access(&self, _: Option<&AccessSnapshot>) -> Result<AccessSnapshot, CoreError> {
        panic!("presentation cannot refresh")
    }
    async fn logout(&self) -> Result<(), CoreError> {
        panic!("channel loss cannot revoke login")
    }
}

#[tokio::test]
async fn nlm071_closed_owner_cannot_present_connected_or_wait_for_an_auth_rpc() {
    use nelomai_client_core::{NativeConnectionIntent, Phase};
    let provider = Arc::new(DisconnectingProvider {
        closed: AtomicBool::new(false),
    });
    let local = CoreLocalStop::new(Arc::new(RunningTunnel));
    local.stop_local_for_transition().await.unwrap();
    let core = ClientCore::new(
        Arc::new(nelomai_client_api::ClientApi::new("http://127.0.0.1:9").unwrap()),
        Arc::new(ReadOnlyRuntime(
            RuntimePaths::new(
                "/synthetic-nlm071-closed-owner",
                RuntimeSlot::Stable,
                "0.2.16",
            )
            .unwrap(),
        )),
        provider.clone(),
        local,
        Arc::new(NoopLogger),
    );
    let connected = core
        .foreground_state(
            core.begin_foreground_observation().await,
            Some(NativeConnectionIntent {
                generation: 1,
                desired_active: true,
            }),
        )
        .await;
    assert_eq!(connected.phase, Phase::Connected);
    provider.closed.store(true, Ordering::SeqCst);
    let state = tokio::time::timeout(
        std::time::Duration::from_millis(100),
        core.foreground_state(
            core.begin_foreground_observation().await,
            Some(NativeConnectionIntent {
                generation: 1,
                desired_active: true,
            }),
        ),
    )
    .await
    .expect("closed owner must not wait for an RPC");
    assert_eq!(state.phase, Phase::Error);
    assert!(state.connection.is_none());
    assert_eq!(core.state().await.phase, Phase::Error);
    assert_eq!(
        tokio::time::timeout(
            std::time::Duration::from_millis(100),
            core.reconcile_external_tunnel_state()
        )
        .await
        .unwrap()
        .phase,
        Phase::Error
    );
}

#[async_trait]
impl RuntimeAuthProvider for Provider {
    async fn state(&self) -> Result<RuntimeAuthState, CoreError> {
        Ok(RuntimeAuthState::Active)
    }
    async fn login(&self, _: RuntimeLogin) -> Result<AccessSnapshot, CoreError> {
        Err(CoreError::SignedOut)
    }
    async fn access(&self, stale: Option<&AccessSnapshot>) -> Result<AccessSnapshot, CoreError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let identity = RuntimeIdentity {
            slot: RuntimeSlot::Stable,
            runtime_version: "0.2.16".into(),
            runtime_contract_version: 1,
            container_version: "0.2.16".into(),
            session_generation: Some(7),
        };
        if stale.is_some_and(|s| s.auth_epoch() != 9) {
            return Err(CoreError::StartCancelled);
        }
        Ok(AccessSnapshot::new(
            "synthetic-access".into(),
            identity,
            9,
            "synthetic-family".into(),
        )
        .unwrap())
    }
    async fn logout(&self) -> Result<(), CoreError> {
        Ok(())
    }
}

#[tokio::test]
async fn neutral_access_port_preserves_the_whole_snapshot_and_has_no_credential_store() {
    let provider = Arc::new(Provider(AtomicUsize::new(0)));
    let core = ClientCore::new(
        Arc::new(nelomai_client_api::ClientApi::new("http://127.0.0.1:9").unwrap()),
        Arc::new(ReadOnlyRuntime(
            RuntimePaths::new(
                "/synthetic-no-filesystem-access",
                RuntimeSlot::Stable,
                "0.2.16",
            )
            .unwrap(),
        )),
        provider.clone(),
        CoreLocalStop::new(Arc::new(StoppedTunnel)),
        Arc::new(NoopLogger),
    );
    let first = core.access_snapshot().await.unwrap();
    let next = core.refresh_access_token(&first).await.unwrap();
    assert_eq!(provider.0.load(Ordering::SeqCst), 2);
    assert_eq!(next.identity().session_generation, Some(7));
    assert_eq!(next.auth_epoch(), 9);
    assert_eq!(next.family(), "synthetic-family");
    assert!(!format!("{next:?}").contains("synthetic-access"));
}

#[tokio::test]
async fn transition_stop_keeps_an_authenticated_runtime_ready() {
    let provider = Arc::new(Provider(AtomicUsize::new(0)));
    let local = CoreLocalStop::new(Arc::new(StoppedTunnel));
    let core = ClientCore::new(
        Arc::new(nelomai_client_api::ClientApi::new("http://127.0.0.1:9").unwrap()),
        Arc::new(ReadOnlyRuntime(
            RuntimePaths::new("/synthetic-transition-stop", RuntimeSlot::Stable, "0.2.16").unwrap(),
        )),
        provider,
        local.clone(),
        Arc::new(NoopLogger),
    );

    local.stop_local_for_transition().await.unwrap();

    let state = core.state().await;
    assert_eq!(state.phase, nelomai_client_core::Phase::Ready);
    assert!(state.connection.is_none());
}

#[test]
fn runtime_login_cannot_supply_install_secret_or_select_the_runtime_target() {
    for field in [
        "install_secret",
        "runtime_slot",
        "runtime_version",
        "container_version",
        "session_generation",
        "app_version",
    ] {
        let mut value = serde_json::json!({"login":"synthetic", "password":"synthetic-password", "device_name":"test"});
        value[field] = serde_json::json!("forbidden");
        assert!(
            serde_json::from_value::<RuntimeLogin>(value).is_err(),
            "{field}"
        );
    }
    let login: RuntimeLogin = serde_json::from_value(serde_json::json!({"login":"synthetic", "password":"synthetic-password", "device_name":"test"})).unwrap();
    assert!(!format!("{login:?}").contains("synthetic-password"));
}
