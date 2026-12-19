//! `vpass` 密码本核心库入口
//!
//! 统一导出错误定义、密码学加解密、加密库存储、剪贴板管理与命令行解析等模块，
//! 供二进制入口 (`main.rs`) 与集成测试共同复用。

pub mod cli;
pub mod clipboard;
pub mod crypto;
pub mod error;
pub mod vault;
