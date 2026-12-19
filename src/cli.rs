//! 命令行参数解析模块
//!
//! 使用 `clap` 声明式 derive 宏定义 `vpass` 的全部 MVP 子命令与参数。
//! 安全约束：
//! - 严禁定义 `-p` / `--password` 等命令行明文密码参数，防止密码落入 Shell 历史记录；
//! - 所有密码交互必须通过运行期终端隐藏回显读取；
//! - 内部后台剪贴板清理子命令使用 `#[command(hide = true)]` 隐藏，不暴露给普通用户帮助菜单。

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::clipboard::DEFAULT_CLEAR_DELAY_SECS;
use crate::error::Result;
use crate::vault::default_vault_path;

/// `vpass` 顶层命令行参数结构体
#[derive(Debug, Parser)]
#[command(
    name = "vpass",
    version,
    about = "本地优先、零信任的轻量级命令行密码本 (MVP)",
    long_about = "本地优先、零信任、单文件加密存储的轻量级命令行密码管理工具。\n所有敏感输入均通过终端隐藏回显读取，禁止通过命令行参数传递密码。"
)]
pub struct Cli {
    /// 指定加密密码库文件路径（默认读取环境变量 VPASS_VAULT 或 `~/.config/vpass/vault.enc`）
    #[arg(long = "vault", global = true, value_name = "PATH")]
    pub vault: Option<PathBuf>,

    /// 具体执行的业务子命令
    #[command(subcommand)]
    pub command: Commands,
}

/// `vpass` 支持的全部 MVP 子命令集合
#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum Commands {
    /// 初始化本地加密密码库并设定主密码
    Init,

    /// 交互式新增一条密码记录（账号、密码、备注）
    Add {
        /// 条目名称（唯一标识，例如 github、gmail）
        name: String,
    },

    /// 校验主密码并获取指定条目的密码（默认复制到剪贴板，不回显明文）
    Get {
        /// 要查询的条目名称
        name: String,

        /// 在终端显式打印密码明文，而非仅复制到剪贴板
        #[arg(long)]
        show: bool,

        /// 复制到剪贴板后的自动清空秒数（默认 15 秒，设为 0 表示不自动清空）
        #[arg(long, default_value_t = DEFAULT_CLEAR_DELAY_SECS)]
        clear_after: u64,
    },

    /// 列出所有已保存条目的名称、用户名与更新时间（绝不显示密码）
    List,

    /// 交互式修改指定条目的用户名、密码或备注
    Edit {
        /// 要修改的条目名称
        name: String,
    },

    /// 二次确认后删除指定条目
    Rm {
        /// 要删除的条目名称
        name: String,
    },

    /// 内部隐藏命令：供后台定时清空剪贴板子进程调用，不对用户展示
    #[command(name = "__clear-clipboard", hide = true)]
    InternalClearClipboard {
        /// 休眠等待的秒数
        delay_secs: u64,
    },
}

impl Cli {
    /// 解析最终生效的密码库文件路径
    ///
    /// 优先级：`--vault` 命令行参数 > `VPASS_VAULT` 环境变量 > 默认路径 `~/.config/vpass/vault.enc`。
    pub fn resolve_vault_path(&self) -> Result<PathBuf> {
        // 1. 优先使用命令行显式指定的 `--vault` 路径
        if let Some(path) = &self.vault {
            return Ok(path.clone());
        }

        // 2. 其次检查环境变量 `VPASS_VAULT`（非空时生效）
        if let Some(env_path) = std::env::var_os("VPASS_VAULT") {
            if !env_path.is_empty() {
                return Ok(PathBuf::from(env_path));
            }
        }

        // 3. 回退到默认路径 `~/.config/vpass/vault.enc`
        default_vault_path()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证 `init`、`add`、`get`、`list`、`edit`、`rm` 全部子命令均可正确解析
    #[test]
    fn test_parse_all_mvp_commands() {
        let cli = Cli::try_parse_from(["vpass", "init"]).unwrap();
        assert_eq!(cli.command, Commands::Init);

        let cli = Cli::try_parse_from(["vpass", "--vault", "my.enc", "add", "github"]).unwrap();
        assert_eq!(cli.vault, Some(PathBuf::from("my.enc")));
        assert_eq!(
            cli.command,
            Commands::Add {
                name: "github".to_string()
            }
        );

        let cli = Cli::try_parse_from(["vpass", "get", "github", "--show"]).unwrap();
        assert_eq!(
            cli.command,
            Commands::Get {
                name: "github".to_string(),
                show: true,
                clear_after: DEFAULT_CLEAR_DELAY_SECS,
            }
        );

        let cli = Cli::try_parse_from(["vpass", "list"]).unwrap();
        assert_eq!(cli.command, Commands::List);

        let cli = Cli::try_parse_from(["vpass", "edit", "github"]).unwrap();
        assert_eq!(
            cli.command,
            Commands::Edit {
                name: "github".to_string()
            }
        );

        let cli = Cli::try_parse_from(["vpass", "rm", "github"]).unwrap();
        assert_eq!(
            cli.command,
            Commands::Rm {
                name: "github".to_string()
            }
        );
    }

    /// 安全验证：命令行严禁接受 `-p` / `--password` 传参，必须解析报错
    #[test]
    fn test_reject_plaintext_password_cli_flag() {
        assert!(Cli::try_parse_from(["vpass", "add", "github", "-p", "123456"]).is_err());
        assert!(Cli::try_parse_from(["vpass", "add", "github", "--password", "123456"]).is_err());
    }

    /// 需求验证：已按要求移除 `gen` 密码生成子命令，输入 `vpass gen` 必须报错
    #[test]
    fn test_reject_removed_gen_command() {
        assert!(Cli::try_parse_from(["vpass", "gen"]).is_err());
    }
}
