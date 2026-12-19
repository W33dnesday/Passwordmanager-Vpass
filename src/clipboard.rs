//! 系统剪贴板写入与后台定时清空模块
//!
//! 安全策略：
//! 1. `vpass get <name>` 默认将密码写入系统剪贴板，不在终端明文回显；
//! 2. 复制完成后拉起一个隐藏的后台子进程，仅通过匿名标准输入管道 (`stdin`) 传递期望密码，
//!    严禁通过命令行参数、环境变量或临时文件传递敏感数据；
//! 3. 到达设定秒数（默认 15 秒）后，仅在剪贴板内容仍与该密码一致时执行清空，
//!    避免误清用户后续新复制的其他内容。

use std::io::{self, Read, Write};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use arboard::Clipboard;
use zeroize::Zeroizing;

use crate::error::{Result, VpassError};

/// 剪贴板默认自动清空等待时间（单位：秒）
pub const DEFAULT_CLEAR_DELAY_SECS: u64 = 15;

/// 判断当前剪贴板文本是否与当初复制的密码一致，决定是否需要执行清空
///
/// 仅当期望密码非空且剪贴板内容尚未被用户覆盖为其他文本时返回 `true`。
pub fn should_clear_clipboard(current_content: &str, expected_secret: &str) -> bool {
    !expected_secret.is_empty() && current_content == expected_secret
}

/// 将指定密码文本写入系统剪贴板
pub fn copy_to_clipboard(secret: &str) -> Result<()> {
    // 1. 连接操作系统原生剪贴板句柄
    let mut clipboard = Clipboard::new().map_err(|e| VpassError::Clipboard(e.to_string()))?;

    // 2. 写入密码文本到系统剪贴板
    clipboard
        .set_text(secret.to_owned())
        .map_err(|e| VpassError::Clipboard(e.to_string()))?;

    Ok(())
}

/// 启动脱离当前终端的后台清理子进程，在 `delay_secs` 秒后条件清空剪贴板
///
/// 当 `delay_secs == 0` 时表示禁用自动清空，直接返回成功。
pub fn spawn_clear_clipboard_worker(expected_secret: &str, delay_secs: u64) -> Result<()> {
    // 1. 延迟时间为 0 时跳过后台清理进程创建
    if delay_secs == 0 {
        return Ok(());
    }

    // 2. 获取当前可执行文件路径，用于拉起自身隐藏子命令 `__clear-clipboard`
    let current_exe = std::env::current_exe()?;
    let mut cmd = Command::new(current_exe);
    cmd.arg("__clear-clipboard")
        .arg(delay_secs.to_string())
        // 仅开启 stdin 匿名管道用于安全传递密码，屏蔽子进程标准输出与标准错误
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    // 3. 在 Windows 平台设置 CREATE_NO_WINDOW 标志，防止后台进程弹出闪烁的控制台黑窗
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    // 4. 启动后台子进程，通过匿名管道写入密码后立即关闭管道（主进程无需等待子进程退出）
    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(expected_secret.as_bytes())?;
        stdin.flush()?;
    }

    Ok(())
}

/// 后台清理子进程的实际执行入口：从 `stdin` 读取期望密码、休眠等待并按需清空剪贴板
pub fn run_clear_clipboard_worker(delay_secs: u64) -> Result<()> {
    // 1. 从匿名标准输入管道读取期望密码，并放入 Zeroizing 缓冲区确保退出时清零内存
    let mut raw_secret = Zeroizing::new(String::new());
    io::stdin().read_to_string(&mut raw_secret)?;

    // 2. 等待指定秒数，期间主命令早已返回，不阻塞用户继续操作终端
    thread::sleep(Duration::from_secs(delay_secs));

    // 3. 唤醒后重新读取当前系统剪贴板内容，仅在内容仍为该密码时执行清空
    if let Ok(mut clipboard) = Clipboard::new() {
        if let Ok(current) = clipboard.get_text() {
            if should_clear_clipboard(&current, &raw_secret) {
                // 优先调用系统清空接口，若个别平台不支持则回退写入空字符串
                if clipboard.clear().is_err() {
                    let _ = clipboard.set_text(String::new());
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证剪贴板内容未变化且非空时应当触发清空
    #[test]
    fn test_should_clear_when_content_matches() {
        assert!(should_clear_clipboard("s3cr3t_pw", "s3cr3t_pw"));
    }

    /// 验证用户已复制其他新内容时，不应误清剪贴板
    #[test]
    fn test_should_not_clear_when_user_copied_something_else() {
        assert!(!should_clear_clipboard("other_text", "s3cr3t_pw"));
    }

    /// 验证空字符串场景不执行无意义的清空操作
    #[test]
    fn test_should_not_clear_when_empty() {
        assert!(!should_clear_clipboard("", ""));
        assert!(!should_clear_clipboard("", "s3cr3t_pw"));
    }
}
