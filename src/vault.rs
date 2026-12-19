//! 密码库数据模型与单文件原子存储模块
//!
//! 负责：
//! 1. 定义 `Vault` 与 `Entry` 的 JSON 序列化结构及内存自动擦除逻辑；
//! 2. 解析默认密码库路径 (`~/.config/vpass/vault.enc`)；
//! 3. 提供零外部依赖的 UTC ISO-8601 时间戳生成函数；
//! 4. 结合 `crypto` 模块完成加密库的初始化、解密加载与原子化写入（防断电损坏 + 权限收紧）。

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto;
use crate::error::{Result, VpassError};

/// 单条密码记录的数据结构
///
/// 实现 `Zeroize`、`Drop` 与 `ZeroizeOnDrop`，确保对象销毁时所有敏感字段在内存中被清零。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// 登录账号或用户名
    pub username: String,
    /// 密码明文（仅存在于内存中，落盘时整体受 AEAD 加密保护）
    pub password: String,
    /// 可选备注信息
    pub notes: String,
    /// 条目最后更新的 UTC ISO-8601 时间戳（例如 `2026-12-19T17:45:00Z`）
    pub updated_at: String,
}

impl Zeroize for Entry {
    fn zeroize(&mut self) {
        // 解构全部字段：未来新增字段时编译器会强制提醒补充清零逻辑
        let Self {
            username,
            password,
            notes,
            updated_at,
        } = self;
        username.zeroize();
        password.zeroize();
        notes.zeroize();
        updated_at.zeroize();
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Entry {}

/// 密码库顶层结构，对应解密后的 JSON Payload
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vault {
    /// 使用有序映射 `BTreeMap`，确保列表展示和序列化结果按条目名称字母序稳定排列
    pub entries: BTreeMap<String, Entry>,
}

/// 在 `Vault` 释放前显式清零所有条目内存，强化敏感数据生命周期安全
impl Drop for Vault {
    fn drop(&mut self) {
        for entry in self.entries.values_mut() {
            entry.zeroize();
        }
    }
}

impl Vault {
    /// 新增或更新指定名称的密码条目，并自动刷新 `updated_at` UTC 时间戳
    pub fn upsert_entry(
        &mut self,
        name: String,
        username: String,
        password: String,
        notes: String,
    ) {
        // 构造最新条目对象并写入当前 UTC 时间戳
        let entry = Entry {
            username,
            password,
            notes,
            updated_at: now_utc_iso8601(),
        };
        // 若同名条目已存在则覆盖，原条目在释放时由 ZeroizeOnDrop 自动清零
        self.entries.insert(name, entry);
    }

    /// 按名称查询密码条目，不存在时返回 `EntryNotFound`
    pub fn get_entry(&self, name: &str) -> Result<&Entry> {
        self.entries
            .get(name)
            .ok_or_else(|| VpassError::EntryNotFound(name.to_string()))
    }

    /// 按名称删除密码条目并返回被删除对象，不存在时返回 `EntryNotFound`
    pub fn remove_entry(&mut self, name: &str) -> Result<Entry> {
        self.entries
            .remove(name)
            .ok_or_else(|| VpassError::EntryNotFound(name.to_string()))
    }

    /// 判断指定名称的条目是否已存在
    pub fn contains_entry(&self, name: &str) -> bool {
        self.entries.contains_key(name)
    }
}

/// 获取默认密码库存储路径：`~/.config/vpass/vault.enc`
///
/// 跨平台兼容：优先读取类 Unix 的 `HOME`，其次读取 Windows 的 `USERPROFILE`。
pub fn default_vault_path() -> Result<PathBuf> {
    // 1. 解析当前用户主目录路径
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .ok_or_else(|| {
            VpassError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "无法获取用户主目录（未设置 HOME 或 USERPROFILE）",
            ))
        })?;

    // 2. 拼接默认路径 `<home>/.config/vpass/vault.enc`
    Ok(PathBuf::from(home)
        .join(".config")
        .join("vpass")
        .join("vault.enc"))
}

/// 将指定 Unix 秒级时间戳格式化为 UTC ISO-8601 字符串 (`YYYY-MM-DDTHH:MM:SSZ`)
///
/// 采用 Howard Hinnant 公历转换算法，纯标准库整数运算，无需引入额外日期库依赖。
pub fn format_unix_timestamp_utc(secs: u64) -> String {
    // 1. 拆分“自 1970-01-01 起的天数”与“当天内的秒数”
    let days = (secs / 86_400) as i64;
    let secs_of_day = secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // 2. 将天数换算为公历年、月、日（正确处理闰年与 400 年周期）
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };

    // 3. 按标准 ISO-8601 UTC 格式拼接输出
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// 生成当前系统时间的 UTC ISO-8601 字符串
pub fn now_utc_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_timestamp_utc(secs)
}

/// 初始化一个新的空加密密码库文件（若已存在则拒绝覆盖）
pub fn init_vault(path: &Path, master_password: &[u8]) -> Result<Vault> {
    // 1. 禁止使用空主密码初始化，确保最低安全基线
    if master_password.is_empty() {
        return Err(VpassError::EmptyPassword);
    }

    // 2. 若目标加密库已存在则中止操作，防止误覆盖已有密码本
    if path.exists() {
        return Err(VpassError::VaultAlreadyExists(path.to_path_buf()));
    }

    // 3. 创建空密码库并以原子方式加密落盘
    let vault = Vault::default();
    save_vault(path, &vault, master_password)?;
    Ok(vault)
}

/// 读取并解密磁盘上的密码库文件为内存中的 `Vault` 实例
pub fn load_vault(path: &Path, master_password: &[u8]) -> Result<Vault> {
    // 1. 检查加密库文件是否存在，不存在时引导用户先执行 `vpass init`
    if !path.exists() {
        return Err(VpassError::VaultNotFound(path.to_path_buf()));
    }

    // 2. 读取完整密文字节并调用 crypto 模块执行 Argon2id + XChaCha20-Poly1305 认证解密
    let encrypted = fs::read(path)?;
    let plaintext = crypto::decrypt(&encrypted, master_password)?;

    // 3. 将受 Zeroizing 保护的 JSON 明文字节反序列化为 Vault 结构体
    let vault: Vault = serde_json::from_slice(plaintext.as_slice())?;
    Ok(vault)
}

/// 将 `Vault` 序列化并加密后，采用“临时文件 + sync_all + 原子重命名”的方式安全写入磁盘
pub fn save_vault(path: &Path, vault: &Vault, master_password: &[u8]) -> Result<()> {
    // 1. 确保父目录存在；在类 Unix 平台上将新建目录收紧为 0700（仅当前用户可访问）
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let parent_existed = parent.exists();
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            if !parent_existed {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
            }
            #[cfg(not(unix))]
            let _ = parent_existed;
        }
    }

    // 2. 将 Vault 序列化为格式化 JSON 并包裹在 Zeroizing 中，防止序列化缓冲残留明文
    let plaintext_json = Zeroizing::new(serde_json::to_vec_pretty(vault)?);

    // 3. 使用全新随机 Salt + Nonce 对 JSON 明文执行认证加密
    let encrypted = crypto::encrypt(plaintext_json.as_slice(), master_password)?;

    // 4. 在目标文件同目录下构造唯一临时文件名，保证后续 rename 在同一文件系统内原子生效
    let tmp_path = build_temp_path(path);

    // 5. 写入临时文件、强制刷盘 (`sync_all`) 并在类 Unix 平台收紧权限为 `0600`
    let write_result = (|| -> Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);

        // 类 Unix 平台创建阶段即指定 0600 权限，避免短暂暴露给同机其他用户
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut file = opts.open(&tmp_path)?;
        file.write_all(&encrypted)?;
        // 确保内核缓冲区数据真正落入持久化介质，降低断电导致文件损坏的风险
        file.sync_all()?;
        // 显式关闭文件句柄（在 Windows 下重命名覆盖前必须关闭写入句柄）
        drop(file);

        // 类 Unix 平台再次强制校验权限为 0600（防止进程 umask 影响）
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        }

        // 6. 原子替换正式密码库文件
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    // 7. 若任意写入或重命名步骤失败，清理残留临时文件并返回错误
    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }

    write_result
}

/// 在目标文件同级目录下生成带进程号和纳秒戳的临时文件路径
fn build_temp_path(target: &Path) -> PathBuf {
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.enc");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(".{file_name}.{}.{nanos}.tmp", std::process::id());
    target.with_file_name(tmp_name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 创建独立的临时测试目录路径，避免测试之间相互污染
    fn unique_temp_vault(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir()
            .join(format!("vpass_test_{}_{}_{}", tag, std::process::id(), nanos))
            .join("vault.enc")
    }

    /// 清理测试产生的临时目录
    fn cleanup_temp_vault(vault_path: &Path) {
        if let Some(parent) = vault_path.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }

    /// 验证 Unix 时间戳到 UTC ISO-8601 字符串的转换准确性（含闰年与常规日期）
    #[test]
    fn test_format_unix_timestamp_utc() {
        assert_eq!(format_unix_timestamp_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_unix_timestamp_utc(1_709_251_199),
            "2024-02-29T23:59:59Z"
        );
        assert_eq!(
            format_unix_timestamp_utc(1_797_702_300),
            "2026-12-19T17:45:00Z"
        );
    }

    /// 验证密码库初始化、重复初始化拦截、以及空密码拒绝逻辑
    #[test]
    fn test_init_vault_and_duplicate_rejection() {
        let path = unique_temp_vault("init");
        cleanup_temp_vault(&path);

        // 空主密码应直接被拒绝
        let empty_err = init_vault(&path, b"").unwrap_err();
        assert!(matches!(empty_err, VpassError::EmptyPassword));

        // 首次初始化应成功创建加密文件
        let vault = init_vault(&path, b"master123").expect("首次初始化应成功");
        assert!(vault.entries.is_empty());
        assert!(path.exists());

        // 再次初始化同一路径必须报错，防止覆盖已有数据
        let dup_err = init_vault(&path, b"master123").unwrap_err();
        assert!(matches!(dup_err, VpassError::VaultAlreadyExists(_)));

        cleanup_temp_vault(&path);
    }

    /// 验证条目的增删改查、持久化加密落盘、原子覆盖、无残留临时文件及错误密码读取失败
    #[test]
    fn test_vault_crud_atomic_save_and_load() {
        let path = unique_temp_vault("crud");
        cleanup_temp_vault(&path);

        // 未初始化时加载应返回 VaultNotFound
        assert!(matches!(
            load_vault(&path, b"master123").unwrap_err(),
            VpassError::VaultNotFound(_)
        ));

        // 初始化并新增条目
        let mut vault = init_vault(&path, b"master123").unwrap();
        vault.upsert_entry(
            "github".to_string(),
            "user@example.com".to_string(),
            "super_secret_password".to_string(),
            "Personal account".to_string(),
        );
        save_vault(&path, &vault, b"master123").expect("首次保存应成功");

        // 校验磁盘文件不包含明文敏感信息
        let raw_bytes = fs::read(&path).unwrap();
        let raw_str = String::from_utf8_lossy(&raw_bytes);
        assert!(!raw_str.contains("super_secret_password"));
        assert!(!raw_str.contains("user@example.com"));

        // 校验同级目录下仅存在正式库文件，无残留 `.tmp` 临时文件
        let siblings: Vec<_> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(siblings.len(), 1);

        // 用正确密码重新加载并核对条目内容
        let mut loaded = load_vault(&path, b"master123").expect("重新加载应成功");
        assert!(loaded.contains_entry("github"));
        let entry = loaded.get_entry("github").unwrap();
        assert_eq!(entry.username, "user@example.com");
        assert_eq!(entry.password, "super_secret_password");
        assert_eq!(entry.notes, "Personal account");
        assert!(entry.updated_at.ends_with('Z'));

        // 修改并二次原子覆盖保存
        loaded.upsert_entry(
            "github".to_string(),
            "new@example.com".to_string(),
            "updated_secret".to_string(),
            "Work account".to_string(),
        );
        save_vault(&path, &loaded, b"master123").expect("原子覆盖保存应成功");

        // 确认覆盖后新值生效，且错误密码无法解密
        assert!(matches!(
            load_vault(&path, b"wrong_master").unwrap_err(),
            VpassError::DecryptionFailed
        ));
        let mut reloaded = load_vault(&path, b"master123").unwrap();
        assert_eq!(
            reloaded.get_entry("github").unwrap().password,
            "updated_secret"
        );

        // 删除条目并验证不存在的条目报错
        let removed = reloaded.remove_entry("github").unwrap();
        assert_eq!(removed.username, "new@example.com");
        assert!(matches!(
            reloaded.get_entry("github").unwrap_err(),
            VpassError::EntryNotFound(_)
        ));

        cleanup_temp_vault(&path);
    }

    /// 验证 `Entry::zeroize` 会清零所有敏感与元数据字段
    #[test]
    fn test_entry_zeroize_clears_all_fields() {
        let mut entry = Entry {
            username: "user@example.com".to_string(),
            password: "super_secret_password".to_string(),
            notes: "secret notes".to_string(),
            updated_at: "2026-12-19T18:00:00Z".to_string(),
        };
        entry.zeroize();
        assert!(entry.username.is_empty());
        assert!(entry.password.is_empty());
        assert!(entry.notes.is_empty());
        assert!(entry.updated_at.is_empty());
    }
}
