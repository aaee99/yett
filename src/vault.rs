use crate::ssh::{Login, Secret};
use rusqlite::{Connection, OpenFlags, OptionalExtension, ffi, params};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, &'static str>;
const ACCESS: &str = "Could not access the local vault.";
const UNLOCK: &str = "Incorrect master password or damaged vault.";
const CIPHER: &str = "SQLCipher unavailable. Vault access blocked.";

pub struct Profile {
    pub id: i64,
    pub label: String,
    pub name: String,
    pub addr: String,
    pub user: String,
    pub key: bool,
}

pub enum Request {
    Inspect,
    Open(Secret, bool),
    Prepare(Login, Option<PathBuf>, bool, Option<i64>, String, bool),
    Load(i64),
    Delete(i64),
    Trust(String, String),
    Keys,
    Forget(String, String),
    Lock,
}

pub enum Reply {
    Locked { create: bool },
    Home(Vec<Profile>),
    Connect(Login),
    Accepted,
    Keys(Vec<(String, String)>),
}

type Job = (Request, async_channel::Sender<Result<Reply>>);
pub struct Vault(async_channel::Sender<Job>);

impl Vault {
    pub fn start() -> Self {
        Self::at(
            std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join("Yett").join("vault.db")),
        )
    }
    pub(crate) fn at(path: Option<PathBuf>) -> Self {
        let (tx, rx) = async_channel::bounded::<Job>(2);
        let _ = std::thread::Builder::new()
            .name("vault".into())
            .spawn(move || {
                let mut db = None;
                while let Ok((request, reply)) = rx.recv_blocking() {
                    let result = path
                        .as_deref()
                        .ok_or(ACCESS)
                        .and_then(|path| execute(path, &mut db, request));
                    let _ = reply.try_send(result);
                }
            });
        Self(tx)
    }

    pub fn submit(&self, request: Request) -> impl Future<Output = Result<Reply>> + use<> {
        let (tx, rx) = async_channel::bounded(1);
        let sent = self.0.try_send((request, tx)).is_ok();
        async move {
            if !sent {
                return Err(ACCESS);
            }
            rx.recv().await.map_err(|_| ACCESS)?
        }
    }
}

fn open(path: &Path, password: &str, create: bool) -> Result<Connection> {
    if password.is_empty() {
        return Err("Enter a master password.");
    }
    if create {
        return create_vault(path, password, |db| {
            db.execute_batch(
            "BEGIN;
            CREATE TABLE credentials(id INTEGER PRIMARY KEY, username TEXT NOT NULL,
                secret TEXT NOT NULL, private_key TEXT);
            CREATE TABLE hosts(id INTEGER PRIMARY KEY AUTOINCREMENT, address TEXT NOT NULL,
                name TEXT NOT NULL DEFAULT '', credential_id INTEGER UNIQUE NOT NULL REFERENCES credentials(id) ON DELETE CASCADE);
            CREATE TABLE trusted_keys(address TEXT PRIMARY KEY, fingerprint TEXT NOT NULL);
            PRAGMA user_version=2;
            COMMIT;"
        ).map_err(|_|ACCESS)
        });
    }
    if fs::metadata(path).map_err(|_| ACCESS)?.len() == 0 {
        return Err(UNLOCK);
    }
    let db = keyed(path, password)?;
    let version: i64 = db
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(|_| UNLOCK)?;
    match version {
        1 => db
            .execute_batch(
                "BEGIN IMMEDIATE;
             ALTER TABLE hosts ADD COLUMN name TEXT NOT NULL DEFAULT '';
             PRAGMA user_version=2;
             COMMIT;",
            )
            .map_err(|_| ACCESS)?,
        2 => {}
        _ => return Err("Unsupported vault version."),
    }
    Ok(db)
}

// Publish a closed database in the same directory without replacing a concurrent creation.
#[cfg(windows)]
fn publish(tmp: &Path, path: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileW(src: *const u16, dst: *const u16) -> i32;
    }
    let wide = |p: &Path| p.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>();
    let (src, dst) = (wide(tmp), wide(path));
    // SAFETY: both UTF-16 paths are terminated and live through the call.
    if unsafe { MoveFileW(src.as_ptr(), dst.as_ptr()) } == 0 {
        Err(ACCESS)
    } else {
        Ok(())
    }
}
#[cfg(not(windows))]
fn publish(tmp: &Path, path: &Path) -> Result<()> {
    fs::hard_link(tmp, path).map_err(|_| ACCESS)
}

fn create_vault(
    path: &Path,
    password: &str,
    init: impl FnOnce(&Connection) -> Result<()>,
) -> Result<Connection> {
    let dir = path.parent().ok_or(ACCESS)?;
    fs::create_dir_all(dir).map_err(|_| ACCESS)?;
    if path.try_exists().map_err(|_| ACCESS)? {
        return Err(ACCESS);
    }
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| ACCESS)?
        .as_nanos();
    let tmp = dir.join(format!(".vault-{}-{nonce}.tmp", std::process::id()));
    fs::File::create_new(&tmp).map_err(|_| ACCESS)?;
    let result = (|| {
        let db = keyed(&tmp, password)?;
        init(&db)?;
        db.close().map_err(|_| ACCESS)?;
        publish(&tmp, path)
    })();
    let _ = fs::remove_file(tmp);
    result?;
    open(path, password, false)
}

fn keyed(path: &Path, password: &str) -> Result<Connection> {
    let db =
        Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE).map_err(|_| ACCESS)?;
    // SAFETY: the connection and password bytes stay live for the entire call.
    let len = i32::try_from(password.len()).map_err(|_| ACCESS)?;
    if unsafe { ffi::sqlite3_key(db.handle(), password.as_ptr().cast(), len) } != ffi::SQLITE_OK {
        return Err(CIPHER);
    }
    let version: String = db
        .query_row("PRAGMA cipher_version", [], |r| r.get(0))
        .map_err(|_| CIPHER)?;
    if version.is_empty() {
        return Err(CIPHER);
    }
    db.execute_batch(
        "PRAGMA temp_store=MEMORY; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF;",
    )
    .map_err(|_| ACCESS)?;
    Ok(db)
}

fn profiles(db: &Connection) -> Result<Reply> {
    let mut query = db
        .prepare(
            "SELECT h.id,c.username,h.address,c.private_key IS NOT NULL,h.name
        FROM hosts h JOIN credentials c ON h.credential_id=c.id ORDER BY h.id DESC",
        )
        .map_err(|_| ACCESS)?;
    let rows = query
        .query_map([], |r| {
            let method = if r.get::<_, bool>(3)? {
                "SSH key"
            } else {
                "Password"
            };
            let name: String = r.get(4)?;
            let user: String = r.get(1)?;
            let addr: String = r.get(2)?;
            let prefix = if name.is_empty() {
                String::new()
            } else {
                format!("{name} · ")
            };
            Ok(Profile {
                id: r.get(0)?,
                label: format!("{prefix}{user}@{addr} · {method}"),
                name,
                user,
                addr,
                key: r.get(3)?,
            })
        })
        .map_err(|_| ACCESS)?;
    Ok(Reply::Home(
        rows.collect::<rusqlite::Result<_>>().map_err(|_| ACCESS)?,
    ))
}

fn prepare(db: &Connection, mut login: Login) -> Result<Reply> {
    login.known = db
        .query_row(
            "SELECT fingerprint FROM trusted_keys WHERE address=?",
            [login.addr.to_string()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| ACCESS)?;
    Ok(Reply::Connect(login))
}

fn execute(path: &Path, slot: &mut Option<Connection>, request: Request) -> Result<Reply> {
    match request {
        Request::Lock | Request::Inspect => {
            *slot = None;
            return Ok(Reply::Locked {
                create: !path.try_exists().map_err(|_| ACCESS)?,
            });
        }
        Request::Open(password, create) => {
            let db = open(path, &password, create)?;
            drop(password);
            let home = profiles(&db)?;
            *slot = Some(db);
            return Ok(home);
        }
        _ => {}
    }
    let db = slot.as_mut().ok_or(ACCESS)?;
    match request {
        Request::Prepare(mut login, file, save, edit, name, reuse_key) => {
            if reuse_key {
                let sql = "SELECT private_key FROM credentials
                    JOIN hosts ON credentials.id=hosts.credential_id WHERE hosts.id=?";
                let key = db
                    .query_row(sql, [edit], |r| r.get(0))
                    .map_err(|_| ACCESS)?;
                login.key = Some(Secret::new(key));
            }
            if let Some(file) = file {
                const LIMIT: usize = 1024 * 1024;
                let mut key = Secret::new(String::with_capacity(LIMIT + 1));
                fs::File::open(file)
                    .and_then(|f| f.take((LIMIT + 1) as u64).read_to_string(&mut key))
                    .map_err(|_| "Could not read the private key.")?;
                if key.is_empty() || key.len() > LIMIT || key.contains('\0') {
                    return Err("Invalid or oversized key file.");
                }
                login.key = Some(key);
            }
            if !save {
                return prepare(db, login);
            }
            let tx = db.transaction().map_err(|_| ACCESS)?;
            if let Some(id) = edit {
                let sql = "UPDATE credentials SET username=?, secret=?, private_key=?
                         WHERE id=(SELECT credential_id FROM hosts WHERE id=?)";
                let changed = tx
                    .execute(
                        sql,
                        params![login.user, login.secret.as_str(), login.key.as_deref(), id],
                    )
                    .map_err(|_| ACCESS)?;
                if changed != 1 {
                    return Err(ACCESS);
                }
                tx.execute(
                    "UPDATE hosts SET address=?,name=? WHERE id=?",
                    params![login.addr, name, id],
                )
                .map_err(|_| ACCESS)?;
            } else {
                tx.execute(
                    "INSERT INTO credentials(username,secret,private_key) VALUES(?,?,?)",
                    params![
                        login.user,
                        login.secret.as_str(),
                        login.key.as_ref().map(|k| k.as_str())
                    ],
                )
                .map_err(|_| ACCESS)?;
                tx.execute(
                    "INSERT INTO hosts(address,credential_id,name) VALUES(?,?,?)",
                    params![login.addr, tx.last_insert_rowid(), name],
                )
                .map_err(|_| ACCESS)?;
            }
            tx.commit().map_err(|_| ACCESS)?;
            profiles(db)
        }
        Request::Load(id) => {
            let login = db
                .query_row(
                    "SELECT address,username,secret,private_key FROM hosts
                JOIN credentials ON credentials.id=hosts.credential_id WHERE hosts.id=?",
                    [id],
                    |r| {
                        Ok(Login {
                            addr: r.get(0)?,
                            user: r.get(1)?,
                            secret: Secret::new(r.get(2)?),
                            key: r.get::<_, Option<String>>(3)?.map(Secret::new),
                            known: None,
                        })
                    },
                )
                .map_err(|_| ACCESS)?;
            prepare(db, login)
        }
        Request::Delete(id) => {
            db.execute(
                "DELETE FROM credentials WHERE id=(SELECT credential_id FROM hosts WHERE id=?)",
                [id],
            )
            .map_err(|_| ACCESS)?;
            profiles(db)
        }
        Request::Keys => {
            let mut q = db
                .prepare("SELECT address,fingerprint FROM trusted_keys ORDER BY address")
                .map_err(|_| ACCESS)?;
            let rows = q
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(|_| ACCESS)?;
            Ok(Reply::Keys(
                rows.collect::<rusqlite::Result<_>>().map_err(|_| ACCESS)?,
            ))
        }
        Request::Forget(addr, fp) => {
            db.execute(
                "DELETE FROM trusted_keys WHERE address=? AND fingerprint=?",
                params![addr, fp],
            )
            .map_err(|_| ACCESS)?;
            profiles(db)
        }
        Request::Trust(addr, fp) => {
            db.execute(
                "INSERT INTO trusted_keys(address,fingerprint) VALUES(?,?)",
                params![addr.to_string(), fp],
            )
            .map_err(|_| "Could not pin host key. Connection blocked.")?;
            Ok(Reply::Accepted)
        }
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_plaintext_database_without_modifying_it() {
        let path = std::env::temp_dir().join(format!(
            "yett-plain-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::File::create_new(&path).unwrap();
        let plain = Connection::open(&path).unwrap();
        plain
            .execute_batch("PRAGMA user_version=1; CREATE TABLE example(value TEXT);")
            .unwrap();
        drop(plain);
        let original = fs::read(&path).unwrap();
        assert!(open(&path, "test-password", false).is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn encrypted_roundtrip() {
        let dir = std::env::temp_dir().join(format!(
            "yett-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("vault.db");
        let mut slot = None;
        let mut run = |req| execute(&path, &mut slot, req);
        let unlock = |s: &str, create| Request::Open(Secret::new(s.into()), create);
        let password = "test'пароль";
        let addr = String::from("127.0.0.1:2222");
        assert!(run(unlock("", true)).is_err());
        assert!(!path.exists());
        assert!(
            create_vault(&path, password, |db| {
                db.execute_batch("BEGIN; CREATE TABLE partial(x);").unwrap();
                Err(ACCESS)
            })
            .is_err()
        );
        assert!(!path.exists());
        let rival = dir.join("rival");
        fs::write(&rival, b"first").unwrap();
        assert!(
            create_vault(&path, password, |db| {
                db.execute_batch("CREATE TABLE example(x);").unwrap();
                fs::rename(&rival, &path).unwrap();
                Ok(())
            })
            .is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), b"first");
        fs::remove_file(&path).unwrap();
        run(unlock(password, true)).unwrap();
        let file = dir.join("key");
        fs::write(&file, "sample-private-key").unwrap();
        for key in [None, Some(file.clone())] {
            run(Request::Prepare(
                Login {
                    addr: addr.clone(),
                    user: "example-user".into(),
                    secret: Secret::new("sample-secret".into()),
                    key: None,
                    known: None,
                },
                key,
                true,
                None,
                String::new(),
                false,
            ))
            .unwrap();
        }
        fs::remove_file(file).unwrap();
        run(Request::Trust(addr.clone(), "sample-fingerprint".into())).unwrap();
        assert!(run(Request::Trust(addr.clone(), "other".into())).is_err());
        run(Request::Lock).unwrap();
        assert!(run(Request::Load(1)).is_err());
        let bytes = fs::read(&path).unwrap();
        for s in [
            "SQLite format 3",
            password,
            "example-user",
            "sample-secret",
            "sample-private-key",
            "sample-fingerprint",
        ] {
            assert!(!bytes.windows(s.len()).any(|w| w == s.as_bytes()));
        }
        // Simulate reopening the previous schema while retaining the existing profiles.
        let db = keyed(&path, password).unwrap();
        db.execute_batch("ALTER TABLE hosts DROP COLUMN name; PRAGMA user_version=1;")
            .unwrap();
        drop(db);
        assert!(run(unlock("wrong", false)).is_err());
        assert!(run(unlock("wrong", true)).is_err());
        let Reply::Home(list) = run(unlock(password, false)).unwrap() else {
            panic!()
        };
        assert_eq!(list.len(), 2);
        for (profile, key) in list.iter().zip([Some("sample-private-key"), None]) {
            let Reply::Connect(login) = run(Request::Load(profile.id)).unwrap() else {
                panic!()
            };
            assert_eq!(login.addr, addr);
            assert_eq!(login.secret.as_str(), "sample-secret");
            assert_eq!(login.key.as_ref().map(|s| s.as_str()), key);
            assert_eq!(login.known.as_deref(), Some("sample-fingerprint"));
            if key.is_some() {
                let updated = Login {
                    addr: addr.clone(),
                    user: "new-user".into(),
                    secret: Secret::new("new-secret".into()),
                    key: None,
                    known: None,
                };
                let Reply::Home(rows) = run(Request::Prepare(
                    updated,
                    None,
                    true,
                    Some(profile.id),
                    "Build".into(),
                    true,
                ))
                .unwrap() else {
                    panic!()
                };
                assert_eq!(rows.len(), 2);
                assert_eq!(rows[0].name, "Build");
                let Reply::Connect(saved) = run(Request::Load(profile.id)).unwrap() else {
                    panic!()
                };
                assert_eq!(saved.key, login.key);
                assert_eq!(saved.user, "new-user");
                assert_eq!(saved.secret.as_str(), "new-secret");
            }
            run(Request::Delete(profile.id)).unwrap();
            assert!(run(Request::Load(profile.id)).is_err());
        }
        let Reply::Keys(keys) = run(Request::Keys).unwrap() else {
            panic!()
        };
        assert_eq!(keys.len(), 1);
        run(Request::Forget(addr, keys[0].1.clone())).unwrap();
        assert!(matches!(run(Request::Keys),Ok(Reply::Keys(keys)) if keys.is_empty()));
        let db = slot.take().unwrap();
        for table in ["credentials", "hosts"] {
            assert_eq!(
                db.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r
                    .get::<_, usize>(0))
                    .unwrap(),
                0
            );
        }
        drop(db);
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
