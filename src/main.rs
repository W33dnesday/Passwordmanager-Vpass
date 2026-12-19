//! `vpass` 命令行密码本程序入口
//!
//! 职责：
//! 1. 解析命令行参数并分发到对应子命令 (`init` / `add` / `get` / `list` / `edit` / `rm`)；
//! 2. 封装终端交互层 `PromptIO`：真实终端下通过 `rpassword` 关闭回显读取密码，
//!    非交互管道场景下按行顺序读取标准输入，同时始终禁止命令行参数传递密码；
//! 3. 协调 `vault`、`crypto`、`clipboard` 模块完成完整的零信任本地密码管理流程。

use std::io::{self, BufRead, IsTerminal, StdinLock, Write};
use std::path::Path;
use std::process::ExitCode;

use clap::Parser;
use zeroize::Zeroizing;

use vpass::cli::{Cli, Commands};
use vpass::clipboard;
use vpass::error::{Result, VpassError};
use vpass::vault;

/// 交互式终端与标准输入统一读取器
///
/// 在单次命令执行期间复用同一个 `StdinLock`，避免管道多行输入时因临时缓冲被销毁导致丢行。
struct PromptIO<'a> {
    /// 共享的标准输入锁，支持按行读取
    stdin: StdinLock<'a>,
    /// 标记标准输入是否连接到真实交互式终端 (TTY)
    stdin_is_tty: bool,
}

impl<'a> PromptIO<'a> {
    /// 初始化输入读取器并检测当前是否处于 TTY 交互终端
    fn new(stdin: StdinLock<'a>) -> Self {
        let stdin_is_tty = io::stdin().is_terminal();
        Self {
            stdin,
            stdin_is_tty,
        }
    }

    /// 读取敏感密码（返回 `Zeroizing<String>`，离开作用域自动擦除内存）
    ///
    /// - TTY 模式：向 `stderr` 输出提示并调用 `rpassword::read_password()` 关闭回显读取；
    /// - 管道模式：从共享 `stdin` 读取单行，仅剥离行尾 `\r`/`\n`，保留密码中的合法空格。
    fn read_secret(&mut self, prompt: &str) -> Result<Zeroizing<String>> {
        // 将提示词输出到 stderr，确保 stdout 保持纯净（便于 get --show 与 list 输出）
        eprint!("{prompt}");
        io::stderr().flush()?;

        if self.stdin_is_tty {
            // 真实终端：使用操作系统底层控制台接口关闭回显，防止肩窥与历史留痕
            let password = rpassword::read_password()?;
            Ok(Zeroizing::new(password))
        } else {
            // 非交互管道（如自动化 CLI 测试）：按行读取并仅裁剪行尾换行符
            let mut raw = Zeroizing::new(String::new());
            self.stdin.read_line(&mut raw)?;
            let trimmed_len = raw.trim_end_matches(&['\r', '\n'][..]).len();
            raw.truncate(trimmed_len);
            Ok(raw)
        }
    }

    /// 读取普通交互文本（用户名、备注、二次确认等），自动去除首尾空白
    fn read_line(&mut self, prompt: &str) -> Result<String> {
        eprint!("{prompt}");
        io::stderr().flush()?;

        let mut line = String::new();
        self.stdin.read_line(&mut line)?;
        Ok(line.trim().to_string())
    }

    /// 向用户发起 `[y/N]` 二次确认，仅当输入 `y` 或 `yes`（不区分大小写）时返回 `true`
    fn confirm(&mut self, prompt: &str) -> Result<bool> {
        let answer = self.read_line(prompt)?;
        Ok(matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes"))
    }
}

/// 程序主入口：执行业务流程并统一格式化错误信息与进程退出码
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("错误: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 解析 CLI 参数并分发至对应子命令处理函数
fn run() -> Result<()> {
    // 1. 解析命令行参数与子命令
    let cli = Cli::parse();

    // 2. 快速分支：若是后台剪贴板清理隐藏子命令，无需解析密码库路径或打开终端交互
    if let Commands::InternalClearClipboard { delay_secs } = cli.command {
        return clipboard::run_clear_clipboard_worker(delay_secs);
    }

    // 3. 解析最终生效的密码库文件路径（--vault > VPASS_VAULT > 默认路径）
    let vault_path = cli.resolve_vault_path()?;

    // 4. 初始化共享终端输入读取器并分发业务子命令
    let stdin = io::stdin();
    let mut prompt_io = PromptIO::new(stdin.lock());

    match cli.command {
        Commands::Init => handle_init(&vault_path, &mut prompt_io),
        Commands::Add { name } => handle_add(&vault_path, &name, &mut prompt_io),
        Commands::Get {
            name,
            show,
            clear_after,
        } => handle_get(&vault_path, &name, show, clear_after, &mut prompt_io),
        Commands::List => handle_list(&vault_path, &mut prompt_io),
        Commands::Edit { name } => handle_edit(&vault_path, &name, &mut prompt_io),
        Commands::Rm { name } => handle_rm(&vault_path, &name, &mut prompt_io),
        Commands::InternalClearClipboard { .. } => unreachable!(),
    }
}

/// 处理 `vpass init`：校验目标路径未占用，二次确认主密码后创建本地加密库文件
fn handle_init(vault_path: &Path, io: &mut PromptIO<'_>) -> Result<()> {
    // 1. 提前拦截已存在的密码库文件，避免用户白白输入两次密码后才报错
    if vault_path.exists() {
        return Err(VpassError::VaultAlreadyExists(vault_path.to_path_buf()));
    }

    // 2. 隐藏回显读取主密码并校验非空
    let master_password = io.read_secret("请输入主密码: ")?;
    if master_password.is_empty() {
        return Err(VpassError::EmptyPassword);
    }

    // 3. 二次输入确认主密码，防止误敲导致日后无法解密
    let confirm_password = io.read_secret("请再次输入主密码确认: ")?;
    if master_password.as_str() != confirm_password.as_str() {
        return Err(VpassError::PasswordMismatch);
    }

    // 4. 创建空密码库并通过 Argon2id + XChaCha20-Poly1305 原子加密写入磁盘
    vault::init_vault(vault_path, master_password.as_bytes())?;
    println!("密码库已初始化: {}", vault_path.display());
    Ok(())
}

/// 辅助函数：校验密码库存在后，提示用户输入主密码并解密加载 `Vault`
///
/// 同时返回受 `Zeroizing` 保护的主密码，供写操作后续重新加密落盘使用。
fn unlock_vault(
    vault_path: &Path,
    io: &mut PromptIO<'_>,
) -> Result<(vault::Vault, Zeroizing<String>)> {
    // 1. 未初始化时提前返回友好引导，无需等待用户输入密码
    if !vault_path.exists() {
        return Err(VpassError::VaultNotFound(vault_path.to_path_buf()));
    }

    // 2. 读取主密码并尝试解密密码库文件
    let master_password = io.read_secret("请输入主密码: ")?;
    let vault = vault::load_vault(vault_path, master_password.as_bytes())?;
    Ok((vault, master_password))
}

/// 处理 `vpass add <name>`：解锁密码库、检测重名冲突、录入账号密码备注并原子写回
fn handle_add(vault_path: &Path, name: &str, io: &mut PromptIO<'_>) -> Result<()> {
    // 1. 解锁并加载当前加密库
    let (mut vault, master_password) = unlock_vault(vault_path, io)?;

    // 2. 若条目名称已存在，提示用户选择覆盖或中止
    if vault.contains_entry(name) {
        let overwrite = io.confirm(&format!("条目 '{name}' 已存在，是否覆盖？[y/N]: "))?;
        if !overwrite {
            return Err(VpassError::Cancelled);
        }
    }

    // 3. 依次录入用户名、条目密码（隐藏回显）和可选备注
    let username = io.read_line("用户名 / 账号: ")?;
    let entry_password = io.read_secret("条目密码（隐藏输入）: ")?;
    if entry_password.is_empty() {
        return Err(VpassError::EmptyPassword);
    }
    let notes = io.read_line("备注（可选，直接回车跳过）: ")?;

    // 4. 更新内存中的密码库，并以全新 Salt/Nonce 原子覆写加密文件
    vault.upsert_entry(
        name.to_string(),
        username,
        entry_password.to_string(),
        notes,
    );
    vault::save_vault(vault_path, &vault, master_password.as_bytes())?;

    println!("已保存条目: {name}");
    Ok(())
}

/// 处理 `vpass get <name>`：默认安全复制密码到剪贴板并定时清空，指定 `--show` 时显式打印
fn handle_get(
    vault_path: &Path,
    name: &str,
    show: bool,
    clear_after: u64,
    io: &mut PromptIO<'_>,
) -> Result<()> {
    // 1. 解锁密码库并检索目标条目
    let (vault, _master_password) = unlock_vault(vault_path, io)?;
    let entry = vault.get_entry(name)?;

    if show {
        // 2A. 显式打印模式：按结构化字段在终端输出条目详情与明文密码
        println!("名称:   {name}");
        println!("账号:   {}", entry.username);
        println!("密码:   {}", entry.password);
        println!("备注:   {}", entry.notes);
        println!("更新于: {}", entry.updated_at);
    } else {
        // 2B. 默认安全模式：将密码写入系统剪贴板，严禁在终端打印密码明文
        clipboard::copy_to_clipboard(&entry.password)?;

        // 3. 启动后台定时清空子进程（仅当 clear_after > 0 时触发）
        if clear_after > 0 {
            if let Err(err) = clipboard::spawn_clear_clipboard_worker(&entry.password, clear_after) {
                eprintln!("警告: 无法启动剪贴板自动清空后台任务: {err}");
                println!("条目 '{name}' 的密码已复制到剪贴板（请手动清空）。");
            } else {
                println!(
                    "条目 '{name}' 的密码已复制到剪贴板，将在 {clear_after} 秒后自动清空。"
                );
            }
        } else {
            println!("条目 '{name}' 的密码已复制到剪贴板。");
        }
    }

    Ok(())
}

/// 处理 `vpass list`：列出所有已保存条目的名称、用户名和更新时间（绝不输出密码）
fn handle_list(vault_path: &Path, io: &mut PromptIO<'_>) -> Result<()> {
    // 1. 解锁密码库
    let (vault, _master_password) = unlock_vault(vault_path, io)?;

    // 2. 空库友好提示
    if vault.entries.is_empty() {
        println!("密码库中暂无条目。");
        return Ok(());
    }

    // 3. 计算名称列与用户名列的最大宽度，实现清晰对齐的终端表格
    let name_width = vault
        .entries
        .keys()
        .map(|k| k.len())
        .max()
        .unwrap_or(4)
        .max(12);
    let user_width = vault
        .entries
        .values()
        .map(|e| e.username.len())
        .max()
        .unwrap_or(8)
        .max(16);

    // 4. 输出表头、分隔线与各条目摘要（严格屏蔽 password 字段）
    println!(
        "{:<name_width$}  {:<user_width$}  UPDATED_AT",
        "NAME", "USERNAME"
    );
    println!(
        "{:-<name_width$}  {:-<user_width$}  {:-<20}",
        "", "", ""
    );
    for (name, entry) in &vault.entries {
        println!(
            "{:<name_width$}  {:<user_width$}  {}",
            name, entry.username, entry.updated_at
        );
    }

    Ok(())
}

/// 处理 `vpass edit <name>`：交互式修改指定条目的用户名、密码或备注（直接回车保留原值）
fn handle_edit(vault_path: &Path, name: &str, io: &mut PromptIO<'_>) -> Result<()> {
    // 1. 解锁密码库并获取目标条目当前快照（不存在直接报错）
    let (mut vault, master_password) = unlock_vault(vault_path, io)?;
    let existing = vault.get_entry(name)?.clone();

    // 2. 逐项提示用户修改；任意字段留空直接回车即沿用原值
    let new_username_input = io.read_line(&format!(
        "新用户名 [当前: {}，直接回车保持不变]: ",
        existing.username
    ))?;
    let new_username = if new_username_input.is_empty() {
        existing.username.clone()
    } else {
        new_username_input
    };

    let new_password_input =
        io.read_secret("新密码（隐藏输入，直接回车保持原密码不变）: ")?;
    let new_password = if new_password_input.is_empty() {
        existing.password.clone()
    } else {
        new_password_input.to_string()
    };

    let new_notes_input = io.read_line(&format!(
        "新备注 [当前: {}，直接回车保持不变]: ",
        existing.notes
    ))?;
    let new_notes = if new_notes_input.is_empty() {
        existing.notes.clone()
    } else {
        new_notes_input
    };

    // 3. 写入更新后的条目、刷新时间戳并原子加密落盘
    vault.upsert_entry(name.to_string(), new_username, new_password, new_notes);
    vault::save_vault(vault_path, &vault, master_password.as_bytes())?;

    println!("已更新条目: {name}");
    Ok(())
}

/// 处理 `vpass rm <name>`：二次确认后删除指定条目并重新加密落盘
fn handle_rm(vault_path: &Path, name: &str, io: &mut PromptIO<'_>) -> Result<()> {
    // 1. 解锁密码库并确认目标条目存在
    let (mut vault, master_password) = unlock_vault(vault_path, io)?;
    let _ = vault.get_entry(name)?;

    // 2. 二次确认删除，降低误删重要账号密码的风险
    let confirmed = io.confirm(&format!(
        "确认永久删除条目 '{name}'？此操作不可撤销 [y/N]: "
    ))?;
    if !confirmed {
        return Err(VpassError::Cancelled);
    }

    // 3. 移除条目并原子加密保存最新状态
    vault.remove_entry(name)?;
    vault::save_vault(vault_path, &vault, master_password.as_bytes())?;

    println!("已删除条目: {name}");
    Ok(())
}
