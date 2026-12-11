//! Local SQLite storage with incremental file-hash caching and ChaCha20-Poly1305 AEAD
//! encryption for identity material, contribution proofs, points history, and override logs.

use std::fmt;
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uncentral_core::AppConfig;
use uncentral_crypto::{CryptoError, LocalIdentity, SignedContributionProof, SymmetricKey};

/// Storage errors.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("json serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Cached incremental hash record for a single file on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedFileHash {
    pub path: String,
    pub size_bytes: u64,
    pub mtime_ns: i64,
    pub blake3_hex: String,
    pub sha256_hex: Option<String>,
}

/// Cached hybrid torrent synthesis result keyed by content fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedTorrentRecord {
    pub model_id: String,
    pub content_fingerprint: String,
    pub infohash_v1: Option<String>,
    pub infohash_v2: Option<String>,
    pub torrent_bytes: Vec<u8>,
}

/// Cached UnixFS CIDv1 metadata record keyed by `(model_id, content_fingerprint, chunk_size)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedIpfsDagRecord {
    pub model_id: String,
    pub content_fingerprint: String,
    pub chunk_size: u32,
    pub root_cid: String,
    pub block_count: u64,
    pub index_file_name: String,
}

/// Recorded user manual override event for adaptive habit learning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverrideEvent {
    pub timestamp_unix: i64,
    pub hour_bucket_2h: u8,
    pub is_weekday: bool,
    pub on_battery: bool,
    pub action: OverrideAction,
}

/// Direction of a manual user override.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OverrideAction {
    Paused,
    Resumed,
    ReducedStrength,
    IncreasedStrength,
}

/// Encrypted local store backed by SQLite in WAL mode.
pub struct EncryptedStore {
    conn: Connection,
    dek: SymmetricKey,
    id_wrap_key: SymmetricKey,
}

impl fmt::Debug for EncryptedStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedStore").finish_non_exhaustive()
    }
}

impl EncryptedStore {
    /// Opens or creates the SQLite store at `path` and runs idempotent schema migrations.
    pub fn open(
        path: &Path,
        dek: SymmetricKey,
        id_wrap_key: SymmetricKey,
    ) -> Result<Self, StorageError> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(path)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        // Cap SQLite page cache (~2 MiB), disable mmap ballooning, cap WAL growth (4 MiB),
        // and overwrite freed pages with zeros immediately (`secure_delete = ON`).
        conn.pragma_update(None, "cache_size", -2000)?;
        conn.pragma_update(None, "temp_store", "MEMORY")?;
        conn.pragma_update(None, "mmap_size", 0)?;
        conn.pragma_update(None, "journal_size_limit", 4_194_304)?;
        conn.pragma_update(None, "secure_delete", "ON")?;
        let store = Self {
            conn,
            dek,
            id_wrap_key,
        };
        store.migrate()?;
        Ok(store)
    }

    /// Opens an in-memory encrypted store for fast unit and integration tests.
    pub fn open_in_memory(
        dek: SymmetricKey,
        id_wrap_key: SymmetricKey,
    ) -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn,
            dek,
            id_wrap_key,
        };
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&self) -> Result<(), StorageError> {
        self.conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS kv_encrypted (
                key TEXT PRIMARY KEY NOT NULL,
                ciphertext BLOB NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS file_hash_cache (
                path TEXT PRIMARY KEY NOT NULL,
                size_bytes INTEGER NOT NULL,
                mtime_ns INTEGER NOT NULL,
                blake3_hex TEXT NOT NULL,
                sha256_hex TEXT
            );

            CREATE TABLE IF NOT EXISTS torrent_cache (
                model_id TEXT PRIMARY KEY NOT NULL,
                content_fingerprint TEXT NOT NULL,
                infohash_v1 TEXT,
                infohash_v2 TEXT,
                torrent_bytes BLOB NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ipfs_dag_cache (
                model_id TEXT PRIMARY KEY NOT NULL,
                content_fingerprint TEXT NOT NULL,
                chunk_size INTEGER NOT NULL,
                ciphertext BLOB NOT NULL
            );

            CREATE TABLE IF NOT EXISTS model_preferences (
                model_id TEXT PRIMARY KEY NOT NULL,
                seeding_enabled INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS contribution_proofs (
                epoch_seq INTEGER PRIMARY KEY NOT NULL,
                period_start_unix INTEGER NOT NULL,
                period_end_unix INTEGER NOT NULL,
                proof_hash_hex TEXT NOT NULL,
                ciphertext BLOB NOT NULL
            );

            CREATE TABLE IF NOT EXISTS override_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_unix INTEGER NOT NULL,
                ciphertext BLOB NOT NULL
            );
            ",
        )?;
        Ok(())
    }

    /// Loads the wrapped local Ed25519 identity or creates and persists a fresh one.
    pub fn load_or_create_identity(&self) -> Result<LocalIdentity, StorageError> {
        let existing: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT ciphertext FROM kv_encrypted WHERE key = 'local_identity'",
                [],
                |row| row.get(0),
            )
            .optional()?;

        if let Some(envelope) = existing {
            return Ok(LocalIdentity::unwrap(&self.id_wrap_key, &envelope)?);
        }

        let identity = LocalIdentity::generate();
        self.save_identity(&identity)?;
        Ok(identity)
    }

    /// Persists or rotates the wrapped local Ed25519 identity.
    pub fn save_identity(&self, identity: &LocalIdentity) -> Result<(), StorageError> {
        let envelope = identity.wrap(&self.id_wrap_key)?;
        self.conn.execute(
            "INSERT INTO kv_encrypted (key, ciphertext, updated_at)
             VALUES ('local_identity', ?1, strftime('%s', 'now'))
             ON CONFLICT(key) DO UPDATE SET ciphertext = excluded.ciphertext, updated_at = excluded.updated_at",
            params![envelope],
        )?;
        Ok(())
    }

    /// Saves an arbitrary serializable value encrypted under `key`.
    pub fn put_encrypted_json<T: Serialize>(
        &self,
        key: &str,
        value: &T,
    ) -> Result<(), StorageError> {
        let plaintext = serde_json::to_vec(value)?;
        let aad = format!("uncentral:kv:{key}");
        let ciphertext = self.dek.seal(aad.as_bytes(), &plaintext)?;
        self.conn.execute(
            "INSERT INTO kv_encrypted (key, ciphertext, updated_at)
             VALUES (?1, ?2, strftime('%s', 'now'))
             ON CONFLICT(key) DO UPDATE SET ciphertext = excluded.ciphertext, updated_at = excluded.updated_at",
            params![key, ciphertext],
        )?;
        Ok(())
    }

    /// Loads and decrypts a JSON value previously stored under `key`.
    pub fn get_encrypted_json<T: for<'de> Deserialize<'de>>(
        &self,
        key: &str,
    ) -> Result<Option<T>, StorageError> {
        let ciphertext: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT ciphertext FROM kv_encrypted WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?;

        match ciphertext {
            Some(ct) => {
                let aad = format!("uncentral:kv:{key}");
                let plaintext = self.dek.open(aad.as_bytes(), &ct)?;
                Ok(Some(serde_json::from_slice(&plaintext)?))
            }
            None => Ok(None),
        }
    }

    /// Loads user application config or returns defaults.
    pub fn load_config(&self) -> Result<AppConfig, StorageError> {
        Ok(self.get_encrypted_json("app_config")?.unwrap_or_default())
    }

    /// Saves user application config encrypted at rest.
    pub fn save_config(&self, config: &AppConfig) -> Result<(), StorageError> {
        self.put_encrypted_json("app_config", config)
    }

    fn hashed_path_key(path: &str) -> String {
        let mut h = blake3::Hasher::new();
        h.update(b"uncentral:file-cache-path:v1:");
        h.update(path.as_bytes());
        h.finalize().to_hex().to_string()
    }

    fn hashed_model_key(model_id: &str) -> String {
        let mut h = blake3::Hasher::new();
        h.update(b"uncentral:model-id:v1:");
        h.update(model_id.as_bytes());
        h.finalize().to_hex().to_string()
    }

    /// Looks up an incremental file hash if `(size_bytes, mtime_ns)` still match.
    /// Stores only a BLAKE3 digest of `path` in SQLite so raw user home paths never appear at rest.
    pub fn get_cached_file_hash(
        &self,
        path: &str,
        size_bytes: u64,
        mtime_ns: i64,
    ) -> Result<Option<CachedFileHash>, StorageError> {
        let key = Self::hashed_path_key(path);
        let row = self
            .conn
            .query_row(
                "SELECT size_bytes, mtime_ns, blake3_hex, sha256_hex
                 FROM file_hash_cache
                 WHERE path = ?1 AND size_bytes = ?2 AND mtime_ns = ?3",
                params![key, size_bytes as i64, mtime_ns],
                |r| {
                    Ok(CachedFileHash {
                        path: path.to_owned(),
                        size_bytes: r.get::<_, i64>(0)? as u64,
                        mtime_ns: r.get(1)?,
                        blake3_hex: r.get(2)?,
                        sha256_hex: r.get(3)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    /// Upserts an incremental file hash entry using a BLAKE3-hashed path key.
    pub fn upsert_file_hash(&self, entry: &CachedFileHash) -> Result<(), StorageError> {
        let key = Self::hashed_path_key(&entry.path);
        self.conn.execute(
            "INSERT INTO file_hash_cache (path, size_bytes, mtime_ns, blake3_hex, sha256_hex)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(path) DO UPDATE SET
               size_bytes = excluded.size_bytes,
               mtime_ns = excluded.mtime_ns,
               blake3_hex = excluded.blake3_hex,
               sha256_hex = excluded.sha256_hex",
            params![
                key,
                entry.size_bytes as i64,
                entry.mtime_ns,
                entry.blake3_hex,
                entry.sha256_hex
            ],
        )?;
        Ok(())
    }

    /// Retrieves a cached deterministic `.torrent` if the content fingerprint matches.
    /// Both the lookup key (`model_id`) and the serialized torrent payload are protected at rest.
    pub fn get_cached_torrent(
        &self,
        model_id: &str,
        content_fingerprint: &str,
    ) -> Result<Option<CachedTorrentRecord>, StorageError> {
        let key = Self::hashed_model_key(model_id);
        let row: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT torrent_bytes
                 FROM torrent_cache
                 WHERE model_id = ?1 AND content_fingerprint = ?2",
                params![key, content_fingerprint],
                |r| r.get(0),
            )
            .optional()?;
        let Some(blob) = row else {
            return Ok(None);
        };
        let aad = format!("uncentral:torrent:{key}");
        let pt = self.dek.open(aad.as_bytes(), &blob)?;
        let mut rec: CachedTorrentRecord = serde_json::from_slice(&pt)?;
        model_id.clone_into(&mut rec.model_id);
        Ok(Some(rec))
    }

    /// Stores a deterministic `.torrent` synthesis record AEAD-encrypted at rest under a hashed key
    /// so raw model names, filenames, and infohashes never appear in plaintext SQLite pages.
    pub fn upsert_cached_torrent(&self, rec: &CachedTorrentRecord) -> Result<(), StorageError> {
        let key = Self::hashed_model_key(&rec.model_id);
        let aad = format!("uncentral:torrent:{key}");
        let plaintext = serde_json::to_vec(rec)?;
        let ciphertext = self.dek.seal(aad.as_bytes(), &plaintext)?;
        self.conn.execute(
            "INSERT INTO torrent_cache (model_id, content_fingerprint, infohash_v1, infohash_v2, torrent_bytes)
             VALUES (?1, ?2, NULL, NULL, ?3)
             ON CONFLICT(model_id) DO UPDATE SET
               content_fingerprint = excluded.content_fingerprint,
               infohash_v1 = NULL,
               infohash_v2 = NULL,
               torrent_bytes = excluded.torrent_bytes",
            params![key, rec.content_fingerprint, ciphertext],
        )?;
        Ok(())
    }

    /// Looks up a cached UnixFS IPFS DAG record if both `content_fingerprint` and `chunk_size` match.
    pub fn get_cached_ipfs_dag(
        &self,
        model_id: &str,
        content_fingerprint: &str,
        chunk_size: u32,
    ) -> Result<Option<CachedIpfsDagRecord>, StorageError> {
        let key = Self::hashed_model_key(model_id);
        let row: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT ciphertext FROM ipfs_dag_cache
                 WHERE model_id = ?1 AND content_fingerprint = ?2 AND chunk_size = ?3",
                params![key, content_fingerprint, i64::from(chunk_size)],
                |r| r.get(0),
            )
            .optional()?;
        match row {
            Some(ct) => {
                let aad = format!("uncentral:ipfs-dag:{key}");
                let pt = self.dek.open(aad.as_bytes(), &ct)?;
                Ok(Some(serde_json::from_slice(&pt)?))
            }
            None => Ok(None),
        }
    }

    /// Inserts or replaces an encrypted UnixFS IPFS DAG metadata cache entry.
    pub fn upsert_cached_ipfs_dag(&self, rec: &CachedIpfsDagRecord) -> Result<(), StorageError> {
        let key = Self::hashed_model_key(&rec.model_id);
        let aad = format!("uncentral:ipfs-dag:{key}");
        let plaintext = serde_json::to_vec(rec)?;
        let ciphertext = self.dek.seal(aad.as_bytes(), &plaintext)?;
        self.conn.execute(
            "INSERT INTO ipfs_dag_cache (model_id, content_fingerprint, chunk_size, ciphertext)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(model_id) DO UPDATE SET
               content_fingerprint = excluded.content_fingerprint,
               chunk_size = excluded.chunk_size,
               ciphertext = excluded.ciphertext",
            params![
                key,
                rec.content_fingerprint,
                i64::from(rec.chunk_size),
                ciphertext
            ],
        )?;
        Ok(())
    }

    /// Persists an IPFS Pinning Service API bearer token AEAD-encrypted at rest.
    pub fn put_ipfs_provider_token(
        &self,
        provider_name: &str,
        token: &str,
    ) -> Result<(), StorageError> {
        let key = format!("ipfs_provider_token:{provider_name}");
        self.put_encrypted_json(&key, &token.to_owned())
    }

    /// Loads an AEAD-encrypted IPFS Pinning Service API bearer token.
    pub fn get_ipfs_provider_token(
        &self,
        provider_name: &str,
    ) -> Result<Option<String>, StorageError> {
        let key = format!("ipfs_provider_token:{provider_name}");
        self.get_encrypted_json(&key)
    }

    /// Removes a stored IPFS Pinning Service API bearer token.
    pub fn delete_ipfs_provider_token(&self, provider_name: &str) -> Result<(), StorageError> {
        let key = format!("ipfs_provider_token:{provider_name}");
        self.conn
            .execute("DELETE FROM kv_encrypted WHERE key = ?1", params![key])?;
        Ok(())
    }

    /// Returns an explicit user override for a model's seeding toggle, if set.
    pub fn get_model_seeding_override(&self, model_id: &str) -> Result<Option<bool>, StorageError> {
        let key = Self::hashed_model_key(model_id);
        let enabled: Option<i64> = self
            .conn
            .query_row(
                "SELECT seeding_enabled FROM model_preferences WHERE model_id = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()?;
        Ok(enabled.map(|v| v != 0))
    }

    /// Persists a user's per-model seeding toggle under a BLAKE3-hashed key (no plaintext model IDs at rest).
    pub fn set_model_seeding_override(
        &self,
        model_id: &str,
        enabled: bool,
    ) -> Result<(), StorageError> {
        let key = Self::hashed_model_key(model_id);
        self.conn.execute(
            "INSERT INTO model_preferences (model_id, seeding_enabled)
             VALUES (?1, ?2)
             ON CONFLICT(model_id) DO UPDATE SET seeding_enabled = excluded.seeding_enabled",
            params![key, i64::from(enabled)],
        )?;
        Ok(())
    }

    /// Appends an encrypted, signed contribution proof epoch.
    pub fn append_signed_proof(
        &self,
        epoch_seq: u64,
        period_start_unix: i64,
        period_end_unix: i64,
        proof: &SignedContributionProof,
    ) -> Result<(), StorageError> {
        let proof_hash_hex = hex::encode(proof.proof_hash_blake3());
        let plaintext = serde_json::to_vec(proof)?;
        let aad = format!("uncentral:proof:{epoch_seq}");
        let ciphertext = self.dek.seal(aad.as_bytes(), &plaintext)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO contribution_proofs
             (epoch_seq, period_start_unix, period_end_unix, proof_hash_hex, ciphertext)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                epoch_seq as i64,
                period_start_unix,
                period_end_unix,
                proof_hash_hex,
                ciphertext
            ],
        )?;
        Ok(())
    }

    /// Loads all stored signed contribution proofs in ascending epoch order.
    pub fn load_all_signed_proofs(&self) -> Result<Vec<SignedContributionProof>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT epoch_seq, ciphertext FROM contribution_proofs ORDER BY epoch_seq ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get::<_, Vec<u8>>(1)?))
        })?;
        let mut proofs = Vec::new();
        for row in rows {
            let (epoch_seq, ct) = row?;
            let aad = format!("uncentral:proof:{epoch_seq}");
            let pt = self.dek.open(aad.as_bytes(), &ct)?;
            proofs.push(serde_json::from_slice(&pt)?);
        }
        Ok(proofs)
    }

    /// Records a manual override event encrypted at rest for adaptive learning.
    pub fn record_override_event(&self, event: &OverrideEvent) -> Result<(), StorageError> {
        let plaintext = serde_json::to_vec(event)?;
        let ciphertext = self.dek.seal(b"uncentral:override-event", &plaintext)?;
        self.conn.execute(
            "INSERT INTO override_events (timestamp_unix, ciphertext) VALUES (?1, ?2)",
            params![event.timestamp_unix, ciphertext],
        )?;
        Ok(())
    }

    /// Loads manual override events recorded at or after `since_unix`.
    pub fn load_override_events(
        &self,
        since_unix: i64,
    ) -> Result<Vec<OverrideEvent>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT ciphertext FROM override_events WHERE timestamp_unix >= ?1 ORDER BY timestamp_unix ASC",
        )?;
        let rows = stmt.query_map(params![since_unix], |r| r.get::<_, Vec<u8>>(0))?;
        let mut events = Vec::new();
        for row in rows {
            let ct = row?;
            let pt = self.dek.open(b"uncentral:override-event", &ct)?;
            events.push(serde_json::from_slice(&pt)?);
        }
        Ok(events)
    }

    /// Panic-mode forensic cleanup: zeroes and removes all transient caches, model preferences,
    /// file hash indices, and override logs, compacts the main database, and truncates the WAL
    /// file so zero deleted pages survive on disk.
    pub fn wipe_transient_state(&self) -> Result<(), StorageError> {
        self.conn.execute_batch(
            "
            DELETE FROM torrent_cache;
            DELETE FROM ipfs_dag_cache;
            DELETE FROM file_hash_cache;
            DELETE FROM model_preferences;
            DELETE FROM override_events;
            VACUUM;
            PRAGMA wal_checkpoint(TRUNCATE);
            ",
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uncentral_crypto::{ContributionProofV1, MasterKey};

    #[test]
    fn identity_and_proof_persistence_roundtrip() {
        let mk = MasterKey::generate();
        let store = EncryptedStore::open_in_memory(
            mk.derive_db_key().unwrap(),
            mk.derive_identity_wrap_key().unwrap(),
        )
        .unwrap();

        let id1 = store.load_or_create_identity().unwrap();
        let id2 = store.load_or_create_identity().unwrap();
        assert_eq!(id1.public_key_bytes(), id2.public_key_bytes());

        let proof = ContributionProofV1 {
            schema_version: 1,
            pubkey_ed25519: id1.public_key_bytes().to_vec(),
            epoch_seq: 1,
            period_start_unix: 1000,
            period_end_unix: 2000,
            prev_proof_blake3: vec![0u8; 32],
            bytes_uploaded: 42_000_000,
            peer_attested_bytes: 0,
            rarity_weighted_points_milli: 5000,
            hours_available_milli: 1000,
            unique_models_kept_alive: 1,
            model_merkle_root: vec![0u8; 32],
            witness_merkle_root: None,
            app_build_id: 1,
        };
        let signed = id1.sign_contribution_proof(&proof).unwrap();
        store.append_signed_proof(1, 1000, 2000, &signed).unwrap();

        let loaded = store.load_all_signed_proofs().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].verify_and_decode().unwrap(), proof);
    }

    #[test]
    fn incremental_file_hash_cache_matches_mtime_and_size() {
        let mk = MasterKey::generate();
        let store = EncryptedStore::open_in_memory(
            mk.derive_db_key().unwrap(),
            mk.derive_identity_wrap_key().unwrap(),
        )
        .unwrap();

        let entry = CachedFileHash {
            path: String::from("/models/a.safetensors"),
            size_bytes: 1024,
            mtime_ns: 9999,
            blake3_hex: "aa".repeat(32),
            sha256_hex: Some("bb".repeat(32)),
        };
        store.upsert_file_hash(&entry).unwrap();

        assert_eq!(
            store
                .get_cached_file_hash("/models/a.safetensors", 1024, 9999)
                .unwrap(),
            Some(entry)
        );
        assert_eq!(
            store
                .get_cached_file_hash("/models/a.safetensors", 1024, 10000)
                .unwrap(),
            None
        );
    }

    #[test]
    fn sqlite_database_never_stores_plaintext_paths_and_rejects_aead_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("privacy_audit.db");
        let mk = MasterKey::generate();
        let db_key = mk.derive_db_key().unwrap();
        let wrap_key = mk.derive_identity_wrap_key().unwrap();

        let sensitive_path = "/home/private-alice-secret/.cache/huggingface/hub/model.safetensors";
        {
            let store = EncryptedStore::open(&db_path, db_key, wrap_key).unwrap();
            let _id = store.load_or_create_identity().unwrap();
            store
                .upsert_file_hash(&CachedFileHash {
                    path: String::from(sensitive_path),
                    size_bytes: 4096,
                    mtime_ns: 12345,
                    blake3_hex: "cc".repeat(32),
                    sha256_hex: Some("dd".repeat(32)),
                })
                .unwrap();
            store.save_config(&AppConfig::default()).unwrap();
            store
                .set_model_seeding_override("hf:secret-org/Secret-Model-70B@main", true)
                .unwrap();
            store
                .upsert_cached_torrent(&CachedTorrentRecord {
                    model_id: String::from("hf:secret-org/Secret-Model-70B@main"),
                    content_fingerprint: String::from("fp-1"),
                    infohash_v1: Some(String::from("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef")),
                    infohash_v2: None,
                    torrent_bytes: b"d4:info4:secret-model-bytesee".to_vec(),
                })
                .unwrap();
            assert_eq!(
                store
                    .get_model_seeding_override("hf:secret-org/Secret-Model-70B@main")
                    .unwrap(),
                Some(true)
            );
            assert!(
                store
                    .get_cached_torrent("hf:secret-org/Secret-Model-70B@main", "fp-1")
                    .unwrap()
                    .is_some()
            );
        }

        // Verify zero plaintext path, username, model name, or torrent bytes exist in SQLite on disk.
        let raw_db_bytes = std::fs::read(&db_path).unwrap();
        let raw_lossy = String::from_utf8_lossy(&raw_db_bytes);
        assert!(
            !raw_lossy.contains("private-alice-secret"),
            "plaintext path leaked into SQLite database on disk!"
        );
        assert!(
            !raw_lossy.contains("model.safetensors"),
            "plaintext filename leaked into SQLite database on disk!"
        );
        assert!(
            !raw_lossy.contains("Secret-Model-70B"),
            "plaintext model_id leaked into SQLite database on disk!"
        );
        assert!(
            !raw_lossy.contains("secret-model-bytes"),
            "plaintext torrent_bytes leaked into SQLite database on disk!"
        );

        // Verify Panic forensic wipe clears file_hash_cache, model_preferences, and torrent_cache
        {
            let store = EncryptedStore::open(
                &db_path,
                mk.derive_db_key().unwrap(),
                mk.derive_identity_wrap_key().unwrap(),
            )
            .unwrap();
            store.wipe_transient_state().unwrap();
            assert_eq!(
                store
                    .get_model_seeding_override("hf:secret-org/Secret-Model-70B@main")
                    .unwrap(),
                None
            );
            assert_eq!(
                store
                    .get_cached_file_hash(sensitive_path, 4096, 12345)
                    .unwrap(),
                None
            );
            assert_eq!(
                store
                    .get_cached_torrent("hf:secret-org/Secret-Model-70B@main", "fp-1")
                    .unwrap(),
                None
            );
        }

        // Tamper fuzz: flipping any byte in encrypted config ciphertext MUST fail AEAD verification.
        let raw_conn = Connection::open(&db_path).unwrap();
        let orig_ct: Vec<u8> = raw_conn
            .query_row(
                "SELECT ciphertext FROM kv_encrypted WHERE key = 'app_config'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(orig_ct.len() >= 40);

        for idx in 0..orig_ct.len() {
            let mut tampered = orig_ct.clone();
            tampered[idx] ^= 0x01;
            raw_conn
                .execute(
                    "UPDATE kv_encrypted SET ciphertext = ?1 WHERE key = 'app_config'",
                    params![tampered],
                )
                .unwrap();
            let store = EncryptedStore::open(
                &db_path,
                mk.derive_db_key().unwrap(),
                mk.derive_identity_wrap_key().unwrap(),
            )
            .unwrap();
            assert!(
                store.load_config().is_err(),
                "AEAD accepted tampered ciphertext at byte offset {idx}!"
            );
        }
    }
}
