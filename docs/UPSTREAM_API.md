# Upstream `pass` / `pass-db` API reference (pass-cli 2.8.1, commit c067476b)

Source: `vendor-ref/pass-cli` (read-only). Paths below are relative to that checkout unless prefixed
`ppt:` = `proton-pass-common` tag 2.4.2, crate `proton-pass-types` (git dep, read from
`~/.cargo/git/checkouts/proton-pass-common-da75b47cde506854/c222715/proton-pass-types/src`).
Everything is `anyhow::Result`; all port traits use `#[async_trait::async_trait]` (Send futures) and
are `Send + Sync`. "UNVERIFIED" = could not be confirmed from source.

## 0. Dependency facts

- `muon`, `muon-test`, `proton-crypto*`, `proton-srp`, `gopenpgp-sys`, `proton-rpgp` come from the
  **private-looking registry `proton`** (`.cargo/config.toml`: `proton = { index = "sparse+https://rust-registry.proton.me/index/" }`).
  Passgate must declare the same `[registries]` entry. `proton-pass-common`/`-types` are git deps (tag 2.4.2).
- `pass/build.rs` generates protobuf code **into the source tree** (`pass/src/domain/protos/`) at build
  time (build.rs `generate_pass_protos`). Works for a git/path dep; would fail on a read-only source.
- `pass` crate features (`pass/Cargo.toml`): `default = []`, `internal = []`, `first-party = []`,
  `tokio-runtime = [tokio, async-compat, muon/transport-hyper]`, `wasm`, `uniffi`. build.rs turns the
  features into cfgs `tokio_runtime` / `wasm_runtime` / `uniffi_runtime`.
- `pass-db` depends on `pass` (no features), `rusqlite 0.43` with `bundled-sqlcipher-vendored-openssl`,
  `deadpool 0.13`. `pass-fs` (worth depending on too) provides `RealFsStorage`.

## 1. Construction and wiring

### 1.1 What pass-cli does (`pass-cli/src/main.rs`)
1. `utils::get_base_dir()` (utils.rs:53): `$PROTON_PASS_SESSION_DIR` or `dirs::data_dir()/proton-pass-cli`, then `.session` subdir, permission-validated.
2. `CliClientFeatures::new(base_dir)` (features/mod.rs:104) -> picks `LocalKeyProvider` from
   `$PROTON_PASS_KEY_PROVIDER` = `keyring` (default) | `fs` | `env` (features/mod.rs:64), calls
   `key_provider.get_key()`, opens `pass_db::DatabaseManager::new(base_dir, key)` (mod.rs:120), and wraps
   pass-db models into port impls (mod.rs:125-135).
3. `client::get_client(base_dir, features)` (pass-cli/src/client.rs:116): `FileSystemSessionStorage::new(base_dir/"session.json")`,
   `ClientConfig::first_party(...)` (first-party only), then
   `pass::auth::client_builder::create_client(key_provider, storage, &config, create_sdk()?, TokioOs::default(), TokioExecutor)`.
4. For non-login commands (main.rs:358-405): `client.get_session(()).await` -> `None` = logged out;
   `session.is_authenticated().await`; `store.read().needs_extra_password()`; then
   `features.set_user_id(user_id)`, `PassClient::new(client, features, account_type, sdk)`,
   `pass::bootstrap_event_sync(&client)`, `telemetry_handler.send_telemetry_if_needed(...)`.
5. After the command: `store.flush().await` (main.rs:297).

### 1.2 Ports and implementations

| Port (all `pass::domain::*` unless noted) | pass-cli concrete type | Provided by a library? |
|---|---|---|
| `LocalKeyProvider` | `KeyringKeyProvider` (features/keyring.rs, service `ProtonPassCLI`, entry `cli-local-key:{sha256(abs base_dir)}`), `FsLocalKeyProvider` (features/mod.rs:169, file `local.key`, 0600, refuses symlinks, 32 bytes), `EnvLocalKeyProvider` (features/env_key_provider.rs:27, SHA-256 of `$PROTON_PASS_ENCRYPTION_KEY`) | No: pass-cli private. Test-only `StaticKeyProvider` in `pass/src/test_tools` (cfg(test)) |
| `pass::auth::SessionStorage` | `FileSystemSessionStorage` (pass-cli/src/storage/session_storage.rs:29): atomic tmp+rename, 0600, rejects symlinks, lock file `session.lock` | No |
| `pass::auth::SessionLock` (optional via `SessionStorage::cross_process_lock`) | `FileSessionLock` (storage/session_lock.rs:37): `std::fs::File::try_lock{,_shared}` polling with backoff, `O_NOFOLLOW`, re-locks if file replaced | No |
| `pass::auth::CredentialProvider` | `CliCredentialProvider` (auth/cli_credential_provider.rs): env `PROTON_PASS_EXTRA_PASSWORD[_FILE]` / `PROTON_PASS_PERSONAL_ACCESS_TOKEN` else prompt | No |
| `pass::auth::AuthEventHandler` | `TerminalEventHandler` (auth/terminal_event_handler.rs:23): println | No |
| `ClientFeatures` (the aggregate) | `CliClientFeatures` (features/mod.rs:88, impl at :273) | No |
| `AccountCrypto` | `pass::pgp::ProtonAccountCrypto` (pass/src/pgp/account.rs:34) | **Yes, `pass`** |
| `PgpCrypto` | `pass::pgp::NativePgpCrypto` (pass/src/pgp/native.rs:30) | **Yes, `pass`** |
| `FsStorage` | `pass_fs::RealFsStorage::new(base_dir)` (pass-fs/src/real.rs:25; writes 0600, no symlink check) | **Yes, `pass-fs`** |
| `TelemetryHandler` | `SqliteTelemetryHandler` (pass-cli/src/telemetry/mod.rs:36) | `pass::domain::NoopTelemetryHandler` (domain/telemetry/mod.rs:85) |
| `DataStorage` | `CliDataStorage` (storage/data_storage.rs) returning the four below | No |
| `ShareKeyStorage` | `DatabaseShareKeyStorage` (storage/share_key_storage.rs:26) over `pass_db::ShareKeyModel` | pass-db gives only the model |
| `FolderKeyStorage` | `DatabaseFolderKeyStorage` over `pass_db::FolderKeyModel` | model only |
| `CoreEventStorage` | `DatabaseCoreEventStorage` over `pass_db::CoreEventCursorModel` | model only |
| `OrganizationPolicyStorage` | `DatabaseOrganizationPolicyStorage` over `pass_db::OrganizationPolicyModel` | model only |
| `UserEventsHandler` (domain/features/user_events_handler.rs:29) | not used by the CLI main path | - |

**pass-db implements none of the traits.** It exposes `DatabaseManager`, `DbConnection`, and models
(`ShareKeyModel`, `FolderKeyModel`, `CoreEventCursorModel`, `OrganizationPolicyModel`,
`TelemetryEventModel`, `ActivityTimeModel`, `UserSettingModel`/`Setting`) with static async CRUD fns,
all keyed by `user_id: &str`. pass-cli's wrappers hold `Arc<tokio::RwLock<Option<String>>>` user_id set
via `set_user_id` after login/session load; with no user_id `get_*` returns `Ok(None)` and `store_*` is
skipped (share_key_storage.rs:46-95). Passgate must copy this pattern (~40 lines per wrapper).

### 1.3 Minimal third-party recipe (tokio-runtime, no first-party)
```rust
use pass::auth::{Authenticator, ClientConfig, TokioRuntime, TokioClient, PassSessionStore};
use pass::domain::{AccountType, ClientFeatures, LocalKeyProvider};
use pass::PassClient;

let key_provider: Arc<dyn LocalKeyProvider> = Arc::new(OurKeychainKeyProvider::new(..));
let db = pass_db::DatabaseManager::new(base_dir.clone(), key_provider.get_key().await?).await?;
let features: Arc<OurFeatures> = Arc::new(OurFeatures::new(base_dir.clone(), key_provider.clone(), db));
//   OurFeatures: ClientFeatures { local key provider, ProtonAccountCrypto, RealFsStorage,
//   NativePgpCrypto, NoopTelemetryHandler, DataStorage(wrappers over pass-db models),
//   on_session_invalidated -> wipe local state }
let config = ClientConfig::new(base_dir.clone(), "passgate")?; // header external-pass-passgate@2.8.1
let sdk = config.sdk()?;                                       // Sdk("external-pass-passgate", "2.8.1")
let storage: Arc<dyn pass::SessionStorage> = Arc::new(OurSessionStorage::new(base_dir.join("session.json")));
let auth = Authenticator::new(key_provider, storage, Arc::new(OurEvents), Arc::new(OurCreds),
                              config, sdk.clone(), TokioRuntime::default());
let (muon_client, store): (TokioClient, Arc<parking_lot::RwLock<PassSessionStore>>) = auth.create_client().await?;
// logged in already?
let logged_in = match muon_client.get_session(()).await { Some(s) => s.is_authenticated().await, None => false }
                && !store.read().needs_extra_password();
let account_type = store.read().account_type();
features.set_user_id(Some(user_id_from_store)).await;  // pass::auth::post_login::get_user_id_from_store(store.clone())
let client = PassClient::new(muon_client, features.clone(), account_type, sdk);
pass::bootstrap_event_sync(&client).await;               // optional: core-event key-change sync
// ... calls ...
store.read().clone().flush().await?;                      // persist refreshed tokens/cookies
```
Note: the version in the external app header is the **pass crate version** (`env!("CARGO_PKG_VERSION")`
inside pass, config.rs:58-64), not Passgate's.

## 2. Exact signatures

### 2.1 `ClientConfig` (pass/src/auth/config.rs)
```rust
#[derive(Clone, Debug)]
pub struct ClientConfig {                       // :23
    pub base_dir: PathBuf, pub environment: Option<String>, pub proxy_config: ProxyConfig,
    pub debug_config: Option<DebugConfig>, pub(crate) app_header: String,
    pub(crate) child_client_id: String, pub post_login_config: PostLoginConfig,
    pub(crate) product_name: String, pub(crate) product_version: String,
    pub locale: Option<String>, pub extra_headers: Vec<ExtraHeader>,
}
pub fn new(base_dir: PathBuf, app_name: &str) -> anyhow::Result<Self>              // :72  client id "external-pass-{ascii letters lowercased}"
#[cfg(feature = "first-party")] pub fn first_party(base_dir, app_header, product_name, product_version) -> Self // :83 client id "cli-pass"
pub fn sdk(&self) -> anyhow::Result<muon::common::sdk::Sdk>                       // :106
pub fn with_environment / with_proxy_config / with_debug_config / with_post_login_config / with_locale / with_extra_headers // :136-164
pub struct ProxyConfig { pub http_proxy: Option<String>, pub https_proxy: Option<String> } // :168, ProxyConfig::from_env() reads HTTP(S)_PROXY / lowercase
pub struct PostLoginConfig { pub create_default_vault: bool, pub default_vault_name: String } // :211, default (true, "Personal")
```
`environment`: `None|"prod"` = prod, `"atlas"`, `"localhost"`, `http...` = custom URL (`/api` appended),
other = atlas scientist name (client_builder.rs:69-84). Store env mismatch => `create_client` errors.

### 2.2 Client builder / runtime (pass/src/auth)
```rust
// client_builder.rs:149  (cfg tokio_runtime)
pub async fn create_client<Os, Ex>(key_provider: Arc<dyn LocalKeyProvider>, storage: Arc<dyn SessionStorage>,
    config: &ClientConfig, sdk: Sdk, os: Os, executor: Ex)
  -> anyhow::Result<(PassAuthClient<Os>, Arc<RwLock<PassSessionStore>>)>   // parking_lot::RwLock
where Os: OperatingSystem, Ex: Spawner, for<'a> <Os::Time as Sleep>::Sleep<'a>: Send + Sync;
// It calls key_provider.get_key() first, loads+decrypts session, spawns the muon driver on `executor`.
// tokio_runtime.rs
pub struct TokioOs {..}  /*:108*/  pub struct TokioExecutor; /*:132*/
pub type TokioContext = os::Context<TokioOs>;  pub type TokioClient = os::PassAuthClient<TokioOs>; // :145-146
pub struct TokioRuntime<Os = TokioOs, Ex = TokioExecutor> { pub os: Os, pub executor: Ex }          // :153 (impl AuthRuntime)
// runtime.rs:31
pub type ClientWithStore<C> = (muon::Client<C>, Arc<RwLock<PassSessionStore>>);
```

### 2.3 `Authenticator` (pass/src/auth/authenticator.rs) — the login entry point
```rust
pub struct Authenticator<R: AuthRuntime> { .. }                                    // :34
pub fn new(key_provider: Arc<dyn LocalKeyProvider>, storage: Arc<dyn SessionStorage>,
           event_handler: Arc<dyn AuthEventHandler>, credential_provider: Arc<dyn CredentialProvider>,
           config: ClientConfig, sdk: Sdk, runtime: R) -> Self                      // :59
pub async fn create_client(&self) -> Result<ClientWithStore<R::Context>>             // :79
pub async fn login_web(&self, client: muon::Client<R::Context>, client_features: Arc<dyn ClientFeatures>,
    store: Arc<RwLock<PassSessionStore>>) -> Result<(PassClient<R::Context>, Vec<u8>)> // :90, Vec<u8> = key passphrase
pub async fn login_personal_access_token(&self, client, client_features, store, token: Option<String>)
    -> Result<(PassClient<R::Context>, Zeroizing<Vec<u8>>)>                          // :165
pub async fn complete_login(&self, pass_client: &PassClient<R::Context>, key: FirstTimeSetupKey) -> Result<()> // :244
```

### 2.4 `PassClient` (pass/src/client.rs) — main vault-ops struct
```rust
pub trait PassClientContext: common::Context<SessionKey = PassSessionKeyType> {}    // :32, PassSessionKeyType = ()
pub struct PassClient<C: PassClientContext = common::StubContext> { .. }              // :35 (Clone)
pub fn new(client: muon::Client<C>, client_features: Arc<dyn ClientFeatures>, account_type: AccountType, sdk: Sdk) -> Self // :58
pub async fn get_session(&self) -> Result<Session<C>>                                 // :129
pub fn get_client_features(&self) -> Arc<dyn ClientFeatures>                          // :136
pub async fn get_key_provider(&self) -> Result<Arc<dyn LocalKeyProvider>>             // :94
```
Concrete type for us: `PassClient<pass::auth::TokioContext>`. Every request goes through `send` (:98);
a server "logged out" error calls `ClientFeatures::on_session_invalidated()` and returns
`SessionInvalidatedError` (check with `pass::AnyhowErrorExt::is_session_invalidated`, error.rs:32).

### 2.5 Port traits (pass/src/domain/features/*, pass/src/auth/*)
```rust
// local_key_provider.rs:23-42
#[derive(Zeroize, ZeroizeOnDrop)] pub struct LocalKey(Vec<u8>);   // LocalKey::new(Vec<u8>), impl AsRef<[u8]>
#[async_trait] pub trait LocalKeyProvider: Send + Sync {
    async fn get_key(&self) -> Result<LocalKey>;     // must be 32 bytes (AES-256-GCM key, crypto.rs KEY_LENGTH=32)
    async fn remove_key(&self) -> Result<()>;
}
// auth/storage.rs:24
#[async_trait] pub trait SessionStorage: Send + Sync {
    async fn load(&self) -> Result<Option<Vec<u8>>>;
    async fn save(&self, data: &[u8]) -> Result<()>;
    async fn exists(&self) -> bool;
    async fn delete(&self) -> Result<()>;
    fn cross_process_lock(&self) -> Option<Arc<dyn SessionLock>> { None }
}
// auth/session_lock.rs:23,47
pub struct SessionLockGuard(Box<dyn Any + Send + Sync>);  // SessionLockGuard::new<T: Send+Sync+'static>(holder) ; Drop releases
#[async_trait] pub trait SessionLock: Send + Sync {
    async fn lock_shared(&self) -> anyhow::Result<SessionLockGuard>;
    async fn lock_exclusive(&self) -> anyhow::Result<SessionLockGuard>;
}
// auth/callbacks.rs:22-38
#[async_trait] pub trait AuthEventHandler: Send + Sync {
    async fn on_web_login_url_generated(&self, url: &str) -> Result<()>;
    async fn on_poll_progress(&self, attempt: u32, max_attempts: u32) -> Result<()>;
    async fn on_web_auth_succeeded(&self) -> Result<()>;
    async fn on_auth_success(&self, message: &str) -> Result<()>;
    async fn on_extra_password_required(&self) -> Result<()>;
    async fn on_info(&self, message: &str) -> Result<()>;
    async fn on_warning(&self, message: &str) -> Result<()>;
    async fn on_error(&self, message: &str) -> Result<()>;
}
#[async_trait] pub trait CredentialProvider: Send + Sync {
    async fn get_extra_password(&self) -> Result<String>;
    async fn get_personal_access_token(&self) -> Result<String>;
}
// client_features.rs:27
#[async_trait] pub trait ClientFeatures: Send + Sync + Any {
    async fn get_local_key_provider(&self) -> Result<Arc<dyn LocalKeyProvider>>;
    async fn get_account_crypto(&self) -> Arc<dyn AccountCrypto>;
    async fn get_fs(&self) -> Arc<dyn FsStorage>;
    async fn get_pgp_crypto(&self) -> Arc<dyn PgpCrypto>;
    async fn get_telemetry_handler(&self) -> Arc<dyn TelemetryHandler>;
    async fn get_data_storage(&self) -> Result<Arc<dyn DataStorage>>;
    async fn on_session_invalidated(&self) -> Result<()>;
}
// data_storage.rs:25
#[async_trait] pub trait DataStorage: Send + Sync {
    async fn get_share_key_storage(&self) -> Arc<dyn ShareKeyStorage>;
    async fn get_folder_key_storage(&self) -> Arc<dyn FolderKeyStorage>;
    async fn get_core_event_storage(&self) -> Arc<dyn CoreEventStorage>;
    async fn get_organization_policy_storage(&self) -> Arc<dyn OrganizationPolicyStorage>;
}
// share_key_storage.rs:23 / folder_key_storage.rs:23 / core_event_storage.rs:22 / organization_policy_storage.rs:23 / fs.rs:23
async fn get_share_keys(&self, share_id: &ShareId) -> Result<Option<Vec<DecryptedShareKey>>>;
async fn store_share_keys(&self, share_id: &ShareId, share_keys: Vec<DecryptedShareKey>) -> Result<()>;
async fn get_folder_keys(&self, share_id: &ShareId, folder_id: &FolderId) -> Result<Option<Vec<DecryptedFolderKey>>>;
async fn store_folder_keys(&self, share_id: &ShareId, folder_id: &FolderId, folder_keys: Vec<DecryptedFolderKey>) -> Result<()>;
pub struct CursorEntry { pub event_id: String, pub updated_at: i64 }
async fn get_cursor(&self) -> Result<Option<CursorEntry>>;  async fn set_cursor(&self, event_id: &str) -> Result<()>;
pub struct OrganizationPolicyEntry { pub policy: OrganizationInfo, pub updated_at: i64 }
async fn get_policy(&self) -> Result<Option<OrganizationPolicyEntry>>;  async fn set_policy(&self, policy: &OrganizationInfo) -> Result<()>;
async fn get_file(&self, path: &Path) -> Result<Vec<u8>>;  async fn file_exists(&self, path: &Path) -> Result<bool>;
async fn store_file(&self, contents: Vec<u8>, path: &Path) -> Result<()>;  async fn remove_file(&self, path: &Path) -> Result<()>;
// domain/telemetry/mod.rs:63-92
pub trait TelemetryEvent: Send + Sync { fn event_type(&self) -> String; fn dimensions(&self) -> HashMap<String,String> { .. } }
#[async_trait] pub trait TelemetryHandler: Send + Sync { async fn emit_telemetry(&self, event: &dyn TelemetryEvent) -> Result<()>; }
pub struct NoopTelemetryHandler;   // returns Ok(())
```
`DecryptedShareKey::new(key_rotation: u8, key: Vec<u8>)` / `.key()` / `.key_rotation`: **plaintext vault keys** are
handed to `ShareKeyStorage`; pass-cli relies on SQLCipher for protection.

### 2.6 Session blob: encrypted by `pass` before `SessionStorage::save` — definitive
`PassSessionStore::serialize` (pass/src/auth/store.rs:556): builds `SerializedStore { auth: Option<muon::auth::Auth>
(UID, user_id, access+refresh tokens, scopes), env, account_type, session_lock_after_seconds, cookies }` (:152),
`serde_json::to_string` (:578), `key_provider.get_key()` (:580), `crypto::encrypt(json, local_key, EncryptionTag::Unknown)`
(:586) and then `self.storage.save(&encrypted)` (:598). Load path: `storage.load()` -> `crypto::decrypt` (:472)
-> JSON. Format (domain/crypto.rs:81-103): AES-256-GCM, random 12-byte nonce prepended, empty AAD.
So **`SessionStorage` only ever sees ciphertext**; wrong key => `GetStoreError::CannotDecrypt` => `create_client` error
("Error decrypting local session", client_builder.rs:125). Writes happen on token refresh/cookie change via
`schedule_persist` on the executor (store.rs:232), `persist_now`, and `flush`.

### 2.7 Telemetry
- Library only calls `TelemetryHandler::emit_telemetry` (pass/src/telemetry.rs:52; errors are logged and swallowed)
  on item create/update/delete/attachment upload. **Nothing is sent by the library unless the app calls
  `PassClient::send_telemetry_events(Vec<TelemetryEventData>)`** (telemetry.rs:67, POST `/data/v1/stats/multiple`).
- pass-cli: `SqliteTelemetryHandler` stores events in pass-db and sends daily if
  `PROTON_PASS_DISABLE_TELEMETRY` is **unset** (`is_telemetry_enabled() = env::var(..).is_err()`, telemetry/mod.rs:42 —
  any value, even empty/"0", disables) **and** account setting `telemetry_enabled` is true (:119-128).
  When disabled it does not even store events (:190).
- Passgate: use `NoopTelemetryHandler` and never call `send_telemetry_events` => zero telemetry.

## 3. Feature flags

- `first-party`: gates only `ClientConfig::first_party` + the `"cli-pass"` child client id (config.rs:66-67, 82-96).
  Everything else (Authenticator, PassClient, vault/item ops, pgp impls) is available without it.
- `internal`: gates `pub mod internal` (lib.rs:54) but **`pass/src/internal/` is absent from the public tree**
  (also `pass-cli/src/internal/`), so enabling it would not compile. Interactive login (`login --interactive`,
  password/TOTP, `internal::login::run_interactive`, main.rs:326-339) lives there => **not available to us**.
- `tokio-runtime`: required for `Authenticator`, `client_builder`, `TokioRuntime`/`TokioClient` (auth/mod.rs:44-69).
- pass-cli feature `no-login-restriction`: skips `can_use_cli()` check (commands/login.rs:30-43).

## 4. API mapping

| Operation | Call | Notes |
|---|---|---|
| Web login | `Authenticator::login_web(client, features, store)` then `complete_login(&pc, FirstTimeSetupKey::Passphrase(pp))` (or `pass::auth::post_login::perform_post_login_setup(&pc, key, &PostLoginConfig)`) | see 4.1 |
| PAT login | `login_personal_access_token(client, features, store, Some("pst_<token>::<key>"))` then `complete_login(.., FirstTimeSetupKey::PersonalAccessToken(k))` | stores `pat_key` |
| Interactive (password/TOTP) | **not in public source** | `FirstTimeSetupKey::UserPassword` exists (first_time_setup.rs:29) but no SRP login code |
| Extra password | automatic inside `login_web` if `!auth.has_scope("pass")` (store.rs:620): `CredentialProvider::get_extra_password` -> SRP `/pass/v1/user/srp/{info,auth}` (auth/extra_password.rs) | |
| Logout | `PassClient::logout(&self) -> Result<()>` (logout.rs:28): server logout + clear cookies. Then flush store, `key_provider.remove_key()`, delete local data (pass-cli commands/logout.rs:49-72 `remove_dir_all(base_dir)`) | |
| Status | `muon_client.get_session(()).await` (Option) + `Session::is_authenticated().await` + `store.read().needs_extra_password()`; `store.read().account_type()`; user: `PassClient::get_info() -> Result<info::UserInfo{ user: UserInfoUser{id,name,email}, env }>` (info.rs:70, GET `/core/v4/users`) | |
| Plan / CLI allowed | `get_user_access() -> Result<UserInfo>` (user/access.rs:150), `can_use_cli() -> Result<bool>` (:164; flag `PassCanUseCli` + `plan.cli_allowed`) | pass-cli logs out if false; server-side enforcement for `external-pass-*` UNVERIFIED |
| List vaults | `list_vaults(&self) -> Result<Vec<Vault>>` (vault/list.rs:39, cached in-memory) | `Vault { id: VaultId, share_id: ShareId, content: VaultData{ name, description, display_preferences } }` (domain/models/vault.rs:27; ppt:models/vault.rs:27) |
| Find vault | `find_vault(&self, vault_name: &str) -> Result<Vault>` (vault/find.rs:29) | exact, case-sensitive, first match |
| List items | `list_items(&self, share_id: &ShareId) -> Result<Vec<Item>>` (item/list.rs:87); `list_items_in_folder`, `list_items_until`, `find_item_in_share(share_id, predicate)` (:146) | fully decrypted `Item`s; includes trashed (pass-cli filters on `item.state`, commands/item/list.rs:172) |
| Get item | `view_item(&self, share_id: &ShareId, item_id: &ItemId) -> Result<ItemDetails>` (item/get_one.rs:90); `ItemDetails { item: Item, attachments: Vec<ItemAttachment> }` | |
| Find item | `find_item(&self, query: FindItemQuery) -> Result<Item>` (item/find.rs:54); `FindItemQuery::new(vault, item)` (:38) | see 4.2 |
| Create login | `create_login(&self, share_id: &ShareId, payload: pass::login::LoginItemCreatePayload, folder_id: Option<&FolderId>) -> Result<ItemId>` (item/create/login.rs:44) | payload: `title, email/username/password/totp_uri: Option<String>, urls: Vec<String>, extra_fields: Vec<pass::custom::CustomFieldPayload{field_name, content: CustomFieldContentPayload::{Text,Hidden,Totp,Timestamp}}>` |
| Other creates | `create_note`, `create_custom`, `create_credit_card`, `create_identity`, `create_ssh_key`, `create_wifi`, `create_alias`, `create_items(...)` | item/create/*.rs |
| Update item | `update_item(&self, share_id, item_id, new_content: ItemData) -> Result<()>` (item/update.rs:62): fetches latest revision, `ItemData::perform_update` merges, PUT with `LastRevision` | mutate via `pass::domain::update_field(&mut ItemData, name, value) -> Result<UpdateFieldResult>` (domain/models/item/mod.rs:60) or `update_field_with_kind(.., ExtraFieldKind)` (extra_field.rs:77) |
| Trash / untrash | `trash_item(&self, share_id, item_id) -> Result<()>` / `untrash_item` (item/trash.rs:82/88) | |
| Delete (permanent) | `delete_item(&self, share_id, item_id) -> Result<()>` (item/delete.rs:81) | whether the server requires trashing first: UNVERIFIED |
| Bulk variants | `trash_items/delete_items/move_items(Vec<ItemRef>)` | `ItemRef` (item/bulk.rs:35) is **not re-exported** (`mod item` private) => unusable externally |
| Vault CRUD | `create_vault(CreateVaultArgs)`, `create_vault_with_name(&str)`, `update_vault_name`, `delete_vault` | vault/*.rs |

### 4.1 Web login mechanics (pass/src/auth/web_login.rs)
1. `GET /auth/sessions/forks` on an unauthenticated session -> `{UserCode, Selector}` (:147).
2. Generate 32-byte key; URL = `{account}/desktop/login?app=pass#payload=` + urlencode(`"0:{UserCode}:{b64 key}:{child_client_id}"`)
   (:246-265); account = `https://account.proton.me` (prod) / `account.proton.black` (atlas/scientist);
   **custom/localhost env => error "Web login is not supported"** (:106).
3. `AuthEventHandler::on_web_login_url_generated(url)`. **No local callback server, no browser launch** in pass; pass-cli just
   prints the URL (terminal_event_handler.rs:27); the `open` crate is only used by `support`.
4. Poll `GET /auth/sessions/forks/{selector}` every 10 s, max 60 attempts (10 min), abort after 3 consecutive transport
   errors (:41-44, :168-244); `on_poll_progress(attempt, 60)` each time.
5. Response `{Payload, Scopes, UID, UserID, AccessToken, RefreshToken}`; `Payload` = b64(16-byte nonce || AES-256-GCM)
   with our key, JSON `{"keyPassword": ..}` (:112-145). `on_web_auth_succeeded()`.
6. `login_web` installs credentials (`new_session_with_credentials`), `persist_store`, runs extra-password if needed,
   `get_info()`, `on_info("Login performed by ..")`, returns `(PassClient, keyPassword bytes)`.
7. Caller must run `complete_login`/`perform_post_login_setup` with `FirstTimeSetupKey::Passphrase` which writes
   `passphrases.enc` via `FsStorage` (account/key_salts.rs:73-123) and creates a "Personal" vault if none exist.
   pass-cli additionally calls `can_use_cli()` and `features.set_user_id(..)` + `bootstrap_event_sync` before it (commands/login.rs:45-72).
   Cancelling = dropping the `login_web` future (no explicit cancel API).

### 4.2 `pass://` references (pass-cli/src/commands/secret_resolver.rs — CLI-private, must be reimplemented)
- Parser: `ItemReference::parse` (:58) via `fluent_uri`; scheme must be `pass`; host = share/vault (percent-decoded),
  first path segment = item, remaining segments joined with `/` = field; trailing `/` rejected; spaces/non-ASCII are
  percent-encoded first (:183); query `?totp=uri|code` (:128-145). `SecretReference::parse` (:203) requires a field.
- Resolver: `PassClientResolver::resolve_secret` (:236) -> `FindItemQuery::new(share, item)` -> `find_item` ->
  `mark_item_read` -> `item.get_field(field)`; `Field::Totp` -> code via `proton_pass_common::totp::TOTP::from_uri(..).generate_token(unix_secs)`
  (commands/item/totp.rs:104) unless `?totp=uri`.
- Matching: **ID mode only if both segments satisfy `is_id`** (`len == 88 && ends_with("==")`, pass/src/utils.rs:45);
  otherwise name mode: vault by exact `content.name`, item by exact `content.title` (first match, trashed not excluded)
  (item/find.rs:73-82). Mixed name/ID does not work.
- Field names (`Item::get_field`, pass/src/domain/models/item/field.rs:30): case-insensitive exact match, then match on the
  part after the last `.`. Names from `Item::fields()` (:55): `title`, `note`, every extra field by its name; Login:
  `email, username, password, totp, totp_uri, urls` (urls joined ", "); CreditCard: `cardholder_name, card_type, number,
  verification_number|cvv|cvc, expiration_date, pin`; Identity: `full_name, email, phone_number, first/middle/last_name,
  birthdate, gender, organization, address, zip_or_postal_code|zip|postal_code, city, state_or_province|state|province,
  country_or_region|country|region, social_security_number|ssn, passport_number|passport, license_number, website,
  company, job_title, ...`; SshKey: `private_key|"private key", public_key|"public key"`; Wifi: `ssid, password, security`;
  sections as `"{section}.{field}"`. Empty values are omitted (=> "field not found").

## 5. Item data model (ppt:models/item/mod.rs unless noted)
```rust
pub struct Item { pub id: ItemId, pub share_id: ShareId, pub vault_id: VaultId, pub content: ItemData,
  pub state: ItemState, pub flags: Vec<ItemFlag>, pub create_time: jiff::civil::DateTime, pub modify_time: ..,
  pub last_use_time: Option<..>, pub folder_id: Option<FolderId>, pub alias_email: Option<String>, pub pinned: bool }
  // pass/src/domain/models/item/mod.rs:228 (Clone, Debug, Serialize, Deserialize)
pub struct ItemData { pub title: String, pub note: String, pub item_uuid: String, pub content: ItemContent,
  pub extra_fields: Vec<ItemExtraField>, pub platform_specific: Option<PlatformSpecific>, pub custom_icon: Option<Vec<u8>> } // :78
pub enum ItemContent { Note(NoteItem), Login(LoginItem), Alias(AliasItem), CreditCard(CreditCardItem),
  Identity(Box<IdentityItem>), SshKey(SshKeyItem), Wifi(WifiItem), Custom(CustomItem) }                      // :632
pub struct LoginItem { pub email: String, pub username: String, pub password: String, pub urls: Vec<String>,
  pub totp_uri: String, pub passkeys: Vec<Passkey>, pub autofill_urls: Vec<AutofillUrl> }                     // :831
pub struct CreditCardItem { cardholder_name, card_type: CardType, number, verification_number, expiration_date, pin } // :1016
pub struct SshKeyItem { private_key, public_key, sections: Vec<CustomSection> }                              // :1399
pub struct WifiItem { ssid, password, security: WifiSecurity, sections: Vec<CustomSection> }                // :1441
pub struct CustomItem { sections: Vec<CustomSection> }  pub struct CustomSection { section_name, section_fields: Vec<ItemExtraField> } // :1489/:1529
pub struct ItemExtraField { pub name: String, pub content: ItemExtraFieldContent }                           // :548
pub enum ItemExtraFieldContent { Text(String), Totp(String), Hidden(String), Timestamp(i64) }              // :577
pub enum ItemState { Active = 1, Trashed = 2 }                                                                // :34
pub enum Field { Text(String), Hidden(String), Totp(String) }  // ppt:models/item/field.rs:23, .value()
pub struct ItemId(..) / ShareId(..) / VaultId(..)  // ppt:models/ids.rs, ::new(String), .value() -> &str, Display
```
Secrets are plain `String`s (no zeroize/secrecy wrapper) once decrypted; `Item::fields()` reports login/wifi passwords as
`Field::Text` (only extra `Hidden` fields are `Field::Hidden`). TOTP stored as otpauth URI (or base32). Decrypted pages are
cached in `PassClient.cache`, XOR-obfuscated with a per-client byte (`memory_xor_key`, item/page_cache.rs:57).

## 6. pass-db instantiation (pass-db/src/db.rs, db_manager.rs)
```rust
pub const DATABASE_NAME: &str = "pass-cli.db";                                        // db.rs:27
impl DatabaseManager {                                                                 // :30 (Clone, deadpool pool)
  pub async fn new(base_dir: PathBuf, encryption_key: LocalKey) -> Result<Self>        // :35 create_dir_all(base_dir), base_dir/pass-cli.db
  pub async fn new_with_path(db_path: String, encryption_key: LocalKey) -> Result<Self> // :56 (use to pick our own filename)
  pub async fn get_connection(&self) -> Result<DbConnection>                           // :88; DbConnection::interact(|&mut rusqlite::Connection| ..)
}
```
- Key: pass-cli passes **the same `LocalKey`** used for the session (features/mod.rs:114-120). SQLCipher keying:
  `PRAGMA key = "x'<hex of 32 raw bytes>'";` (db_manager.rs:25-33, 85) = raw key, **no PBKDF2 derivation**; key kept in
  memory XORed with a random byte (:43-55). Wrong key => error on first query (:86-99).
- Runs embedded migrations on open (tables: telemetry_events, activity_time, share_keys, folder_keys, user_settings,
  core_event_cursors, organization_policies; migration.rs).

## 7. Testing aids
- `pass/src/test_tools/` is `#[cfg(test)] mod test_tools` (lib.rs:30-32) => **not usable from Passgate**. Contents:
  `StaticKeyProvider`, `InMemory{ShareKey,FolderKey,CoreEvent,OrganizationPolicy,Data}Storage`, `TestClientFeatures`
  (client_features.rs), `InMemoryFsStorage`, `MuonServerExt::{handler, handler_with_method}` path/method matchers
  returning `Arc<AtomicBool>` hit flags, `make_test_pass_client[_with_setup]`, `success(..)`, `setup_vault_share`,
  `setup_share_keys`, `ItemRevisionBuilder`, `encrypt_item_contents` (muon_ext.rs, helpers.rs, setup_user_data.rs). Copy patterns, not code.
- `muon-test` 7.0.0 (proton registry, dev-dep of pass): tests use `#[muon_test::test] async fn t(server: muon_test::Server)`,
  `let (raw_client, api) = server.client::<()>();` (a `TestClient<()>` + in-process `ProtonAPI` fake with
  `add_handler(|req| Option<Response>)`); `PassClient<muon_test::server::TestContext<()>>` (muon_ext.rs:30). 156 such tests.
  It is a programmable HTTP fake, not a behavioural Pass server. Crate source not available locally: details beyond
  usage in pass tests and whether the registry is publicly fetchable are UNVERIFIED.
- No standalone fake server exists. Contract tests options: muon-test at the PassClient level, or `ClientConfig.environment
  = "http://127.0.0.1:port"` against our own stub (custom env: no TLS pins, `/api` suffix; web login refuses custom env,
  so seed a session via our `SessionStorage` or use PAT login). `pass/tests/item_update_tests.rs` only tests `ItemData` updates.

## 8. Surprises / gotchas
- **Env vars read by the library itself**: only `HTTP_PROXY`/`HTTPS_PROXY` (and lowercase) via `ProxyConfig::from_env` and
  when `proxy_config` is set (config.rs:173-203, client_builder.rs:180-192). All `PROTON_PASS_*` vars are pass-cli only.
- **Files written by `pass` (via our `FsStorage`, relative paths)**: `passphrases.enc` (user key passphrases,
  account/key_salts.rs:27), `user_keys.enc` (locked user keys cache, user_keys.rs:27), `pat_key` (first_time_setup.rs:26);
  all AES-GCM encrypted with the LocalKey. `ClientConfig.base_dir` is not used by the library for I/O.
- pass-cli base_dir contents: `session.json`, `session.lock`, `session.tmp.*`, `pass-cli.db`, `local.key` (fs provider),
  the three files above, update-check state. Logout = `remove_dir_all(base_dir)`.
- `sysinfo` (no default features, `system`) is used once to build the User-Agent OS string (domain/os_info/{macos,linux,
  windows}.rs, cached in a global `OnceLock` os_info/mod.rs:70); UA = `Proton{Product}/{version} ({os})`. That is the only global state in `pass`.
- Cross-process lock: optional. If `cross_process_lock()` returns `Some`, muon reads take the shared lock and reload the
  session from storage; writes take the exclusive lock, reload, then persist holding it (auth/muon_store.rs:128-169,
  store.rs:301-397). Lock acquisition failure is logged and ignored. Return `None` if only the daemon touches the session.
  Lock futures must be cancel-safe and use OS-released locks (session_lock.rs:38-46).
- Session persistence is fire-and-forget on the executor after token refresh; call `flush()` before process exit.
- `create_client` calls `key_provider.get_key()` up front: a key provider that prompts (keychain) is hit at startup.
- `on_session_invalidated` is invoked by the library on server logout errors; pass-cli wipes base_dir there.
- Header/SDK: pass-cli uses `Sdk::new("pass-cli", ver)` (utils.rs:152); external clients should use `config.sdk()`.
- `bootstrap_event_sync` (core_events.rs:54) needs `CoreEventStorage`; it is a no-op for PAT/agent sessions.
- `PassClient::get_info` returns `info::UserInfo` (not re-exported, accessible via fields); `pass::UserInfo` is a different type (user/access.rs).
