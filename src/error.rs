//! 统一错误类型定义模块
//!
//! 将底层密码学、文件系统、JSON 序列化及剪贴板等技术细节转化为面向用户的清晰中文提示，
//! 避免直接泄露底层实现或敏感错误上下文。

use std::path::PathBuf;
use thiserror::Error;

/// `vpass` 全局业务与系统错误枚举
#[derive(Debug, Error)]
pub enum VpassError {
    /// 文件长度不足或魔数不匹配，无法识别为合法的密码库文件
    #[error("无效的密码库文件格式")]
    InvalidFormat,

    /// 文件头中声明的格式版本号不受当前程序支持
    #[error("不支持的密码库版本: {0}")]
    UnsupportedVersion(u8),

    /// Argon2id 密钥派生参数或计算过程出错
    #[error("密钥派生失败: {0}")]
    KdfError(String),

    /// AEAD 认证标签校验失败（主密码错误、密文被修改或文件头被篡改）
    #[error("解密失败：主密码错误或文件已被篡改")]
    DecryptionFailed,

    /// AEAD 加密过程出现异常
    #[error("加密失败")]
    EncryptionFailed,

    /// 目标路径尚未初始化密码库文件
    #[error("密码库不存在: {0}，请先执行 `vpass init` 初始化")]
    VaultNotFound(PathBuf),

    /// 目标路径已存在密码库文件，阻止误操作直接覆盖
    #[error("密码库已存在: {0}，如需重新初始化请先备份并删除原文件")]
    VaultAlreadyExists(PathBuf),

    /// 查询、修改或删除了不存在的条目名称
    #[error("未找到条目: {0}")]
    EntryNotFound(String),

    /// 初始化时两次输入的主密码不一致
    #[error("两次输入的主密码不一致")]
    PasswordMismatch,

    /// 用户输入了空的主密码或空条目密码
    #[error("密码不能为空")]
    EmptyPassword,

    /// JSON 序列化或反序列化失败
    #[error("数据序列化失败: {0}")]
    Serialization(#[from] serde_json::Error),

    /// 剪贴板读写失败（例如无图形界面环境或系统剪贴板不可用）
    #[error("剪贴板操作失败: {0}（可使用 `--show` 参数直接显示密码）")]
    Clipboard(String),

    /// 底层文件读写或终端输入输出错误
    #[error("IO 错误: {0}")]
    Io(#[from] std::io::Error),

    /// 用户主动中止了覆盖或删除等交互操作
    #[error("操作已取消")]
    Cancelled,
}

/// 项目统一 `Result` 别名，简化各模块返回值签名
pub type Result<T> = std::result::Result<T, VpassError>;
