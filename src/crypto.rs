//! 核心密码学加解密模块
//!
//! 采用工业界验证的现代密码学组合：
//! - 密钥派生 (KDF)：Argon2id（64 MiB 内存、3 次迭代、1 线程）
//! - 认证加密 (AEAD)：XChaCha20-Poly1305（256-bit 密钥 + 192-bit 扩展 Nonce）
//! - 内存安全：通过 `Zeroizing` 在作用域结束时自动擦除密钥与明文
//!
//! 密文二进制文件布局（头部共 45 字节，整体作为 AAD 参与认证）：
//! `MAGIC(4B) | VERSION(1B) | SALT(16B) | NONCE(24B) | CIPHERTEXT + POLY1305_TAG(16B)`

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use zeroize::Zeroizing;

use crate::error::{Result, VpassError};

/// 文件魔数常量，固定为 `VPAS`，用于快速校验文件是否属于本程序格式
pub const MAGIC: &[u8; 4] = b"VPAS";
/// 当前加密文件格式版本号，预留给未来算法迁移与兼容升级
pub const FORMAT_VERSION: u8 = 1;
/// Argon2id 随机盐值长度（16 字节 = 128 bit）
pub const SALT_LEN: usize = 16;
/// XChaCha20-Poly1305 随机 Nonce 长度（24 字节 = 192 bit）
pub const NONCE_LEN: usize = 24;
/// 对称加密密钥长度（32 字节 = 256 bit）
pub const KEY_LEN: usize = 32;
/// 明文文件头总长度：MAGIC(4) + VERSION(1) + SALT(16) + NONCE(24) = 45 字节
pub const HEADER_LEN: usize = MAGIC.len() + 1 + SALT_LEN + NONCE_LEN;

/// Argon2id 内存开销：64 MiB（以 KiB 为单位），用于提高 GPU/ASIC 暴力破解成本
const ARGON2_M_COST_KIB: u32 = 65_536;
/// Argon2id 时间迭代次数：3 次
const ARGON2_T_COST: u32 = 3;
/// Argon2id 并行度：1 线程（兼顾跨平台一致性与 CLI 解锁响应速度）
const ARGON2_P_COST: u32 = 1;

/// 使用 Argon2id 从主密码和随机 Salt 派生 256-bit 对称加密密钥
///
/// 返回值包裹在 `Zeroizing` 智能指针中，离开作用域后自动用零覆写底层内存。
fn derive_key(password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    // 1. 构造 Argon2id 参数配置与算法实例（采用 Argon2 v0x13 标准版本）
    let params = Params::new(ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST, Some(KEY_LEN))
        .map_err(|e| VpassError::KdfError(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    // 2. 分配受 Zeroizing 保护的 32 字节密钥缓冲区，并执行密钥派生
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password, salt, key.as_mut())
        .map_err(|e| VpassError::KdfError(e.to_string()))?;

    Ok(key)
}

/// 加密明文数据，返回包含 45 字节文件头的完整密文字节流
pub fn encrypt(plaintext: &[u8], password: &[u8]) -> Result<Vec<u8>> {
    // 1. 使用操作系统密码学安全随机数生成器 (OsRng) 生成全新的 Salt 与 Nonce
    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    // 2. 通过 Argon2id 派生本次加密的 256-bit 密钥，并初始化 XChaCha20-Poly1305 加密器
    let key = derive_key(password, &salt)?;
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let nonce = XNonce::from_slice(&nonce_bytes);

    // 3. 组装 45 字节明文头部；同时将其作为 AAD（附加认证数据）绑定到 Poly1305 标签中，
    //    确保攻击者修改魔数、版本号、Salt 或 Nonce 任意字节时都会触发校验失败
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.push(FORMAT_VERSION);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce_bytes);

    // 4. 执行认证加密，得到密文 + 16 字节 Poly1305 认证标签
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &header,
            },
        )
        .map_err(|_| VpassError::EncryptionFailed)?;

    // 5. 拼接文件头与密文主体，返回最终待落盘字节流（临时派生密钥在此处自动清零释放）
    let mut output = header;
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

/// 解密完整密文字节流，校验头部完整性后返回受 `Zeroizing` 保护的明文字节数组
pub fn decrypt(data: &[u8], password: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    // 1. 校验输入长度是否至少包含完整的 45 字节文件头
    if data.len() < HEADER_LEN {
        return Err(VpassError::InvalidFormat);
    }

    // 2. 校验文件魔数，快速拒绝非 vpass 格式的损坏或误选文件
    if &data[0..4] != MAGIC {
        return Err(VpassError::InvalidFormat);
    }

    // 3. 校验格式版本号，保证仅解析当前支持的密码库协议版本
    let version = data[4];
    if version != FORMAT_VERSION {
        return Err(VpassError::UnsupportedVersion(version));
    }

    // 4. 按固定偏移切片提取完整头部（AAD）、Salt、Nonce 与密文主体
    let header = &data[0..HEADER_LEN];
    let salt = &data[5..5 + SALT_LEN];
    let nonce_bytes = &data[5 + SALT_LEN..HEADER_LEN];
    let ciphertext = &data[HEADER_LEN..];

    // 5. 使用相同 Salt 重新派生 256-bit 解密密钥并初始化 AEAD 解密器
    let key = derive_key(password, salt)?;
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let nonce = XNonce::from_slice(nonce_bytes);

    // 6. 执行认证解密：同时验证主密码正确性、密文完整性与文件头 AAD 完整性
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: header,
            },
        )
        .map_err(|_| VpassError::DecryptionFailed)?;

    // 7. 使用 Zeroizing 包装明文返回，防止调用方释放后明文残留在堆内存中
    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::VpassError;

    /// 验证正确主密码下：加密后再解密能够完整还原原始明文，且头部元数据合法
    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let password = b"my_super_secret_master_pass";
        let plaintext = br#"{"entries":{"github":{"username":"dev","password":"123"}}}"#;

        let encrypted = encrypt(plaintext, password).expect("加密应成功");
        assert!(encrypted.len() > HEADER_LEN);
        assert_eq!(&encrypted[0..4], MAGIC);
        assert_eq!(encrypted[4], FORMAT_VERSION);

        let decrypted = decrypt(&encrypted, password).expect("解密应成功");
        assert_eq!(decrypted.as_slice(), plaintext);
    }

    /// 验证使用错误主密码解密时必须返回 `DecryptionFailed`
    #[test]
    fn test_wrong_password_fails() {
        let encrypted = encrypt(b"secret", b"correct_pass").unwrap();
        let err = decrypt(&encrypted, b"wrong_pass").unwrap_err();
        assert!(matches!(err, VpassError::DecryptionFailed));
    }

    /// 验证密文主体被篡改任意字节后，Poly1305 标签校验必须失败
    #[test]
    fn test_tampered_ciphertext_fails() {
        let mut encrypted = encrypt(b"secret", b"pass").unwrap();
        let last = encrypted.len() - 1;
        encrypted[last] ^= 0xFF;

        let err = decrypt(&encrypted, b"pass").unwrap_err();
        assert!(matches!(err, VpassError::DecryptionFailed));
    }

    /// 验证明文文件头（如 Salt）被篡改后，受 AAD 保护必须校验失败
    #[test]
    fn test_tampered_header_fails() {
        let mut encrypted = encrypt(b"secret", b"pass").unwrap();
        // 篡改 Salt 中的一个字节（该头部作为 AAD 参与 Poly1305 认证）
        encrypted[6] ^= 0x01;

        let err = decrypt(&encrypted, b"pass").unwrap_err();
        assert!(matches!(err, VpassError::DecryptionFailed));
    }

    /// 验证截断文件、错误魔数和不支持的版本号能够被准确识别并报错
    #[test]
    fn test_invalid_format_and_unsupported_version_fail() {
        // 数据长度小于 45 字节文件头
        assert!(matches!(
            decrypt(b"short", b"pass").unwrap_err(),
            VpassError::InvalidFormat
        ));

        // 魔数不匹配
        let mut bad_magic = vec![0u8; HEADER_LEN + 16];
        bad_magic[0..4].copy_from_slice(b"NOPE");
        assert!(matches!(
            decrypt(&bad_magic, b"pass").unwrap_err(),
            VpassError::InvalidFormat
        ));

        // 版本号不受支持
        let mut bad_version = vec![0u8; HEADER_LEN + 16];
        bad_version[0..4].copy_from_slice(MAGIC);
        bad_version[4] = 99;
        assert!(matches!(
            decrypt(&bad_version, b"pass").unwrap_err(),
            VpassError::UnsupportedVersion(99)
        ));
    }

    /// 验证相同明文与密码连续加密两次，因随机 Salt 与 Nonce 产生的密文必然不同
    #[test]
    fn test_random_salt_and_nonce_produce_distinct_ciphertexts() {
        let a = encrypt(b"same_plaintext", b"same_pass").unwrap();
        let b = encrypt(b"same_plaintext", b"same_pass").unwrap();
        assert_ne!(a, b);
    }
}
