//! 把 .ico 写进 exe 资源（资源管理器/桌面看到的文件图标）。
//!
//! 运行时 exe 被自己锁住，不能原地改写。图标导出必须显式指定一个新文件，
//! 不覆盖已有文件，也不登记系统重启替换。
use windows_sys::Win32::System::LibraryLoader::{
    BeginUpdateResourceW, EndUpdateResourceW, UpdateResourceW,
};

const RT_ICON: u16 = 3;
const RT_GROUP_ICON: u16 = 14;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[repr(C)]
struct DirEntry {
    w: u8,
    h: u8,
    colors: u8,
    reserved: u8,
    planes: u16,
    bitcount: u16,
    bytes: u32,
    offset: u32,
}

/// 解析 .ico，返回 (图像数据列表, 对应的 GRPICONDIRENTRY 前 12 字节)
fn parse_ico(data: &[u8]) -> Option<(Vec<Vec<u8>>, Vec<[u8; 12]>)> {
    if data.len() < 6 {
        return None;
    }
    let reserved = u16::from_le_bytes([data[0], data[1]]);
    let kind = u16::from_le_bytes([data[2], data[3]]);
    let count = u16::from_le_bytes([data[4], data[5]]) as usize;
    if reserved != 0 || kind != 1 || count == 0 || count > 64 {
        return None;
    }
    let mut images = Vec::new();
    let mut entries = Vec::new();
    for i in 0..count {
        let off = 6 + i * 16;
        if off + 16 > data.len() {
            return None;
        }
        let e = DirEntry {
            w: data[off],
            h: data[off + 1],
            colors: data[off + 2],
            reserved: data[off + 3],
            planes: u16::from_le_bytes([data[off + 4], data[off + 5]]),
            bitcount: u16::from_le_bytes([data[off + 6], data[off + 7]]),
            bytes: u32::from_le_bytes([data[off + 8], data[off + 9], data[off + 10], data[off + 11]]),
            offset: u32::from_le_bytes([
                data[off + 12],
                data[off + 13],
                data[off + 14],
                data[off + 15],
            ]),
        };
        let s = e.offset as usize;
        let len = e.bytes as usize;
        if s + len > data.len() || len == 0 {
            return None;
        }
        images.push(data[s..s + len].to_vec());
        let mut g = [0u8; 12];
        g[0] = e.w;
        g[1] = e.h;
        g[2] = e.colors;
        g[3] = e.reserved;
        g[4..6].copy_from_slice(&e.planes.to_le_bytes());
        g[6..8].copy_from_slice(&e.bitcount.to_le_bytes());
        g[8..12].copy_from_slice(&e.bytes.to_le_bytes());
        entries.push(g);
    }
    Some((images, entries))
}

/// 把 ico 写入指定 exe（必须是**未运行**的副本）的图标资源
unsafe fn patch_file(exe: &str, ico: &[u8]) -> bool {
    let Some((images, entries)) = parse_ico(ico) else {
        return false;
    };
    let h = BeginUpdateResourceW(wide(exe).as_ptr(), 0);
    if h.is_null() {
        return false;
    }
    let mut ok = true;
    // RT_ICON：每张图一个 id（1..n）
    for (i, img) in images.iter().enumerate() {
        let id = (i + 1) as usize as *const u16;
        let r = UpdateResourceW(
            h,
            RT_ICON as *const u16,
            id,
            0,
            img.as_ptr() as *const core::ffi::c_void,
            img.len() as u32,
        );
        if r == 0 {
            ok = false;
        }
    }
    // RT_GROUP_ICON：id=1，内容 = 头 + 每组项（nID 指向上面）
    if ok {
        let mut grp = Vec::with_capacity(6 + entries.len() * 14);
        grp.extend_from_slice(&0u16.to_le_bytes());
        grp.extend_from_slice(&1u16.to_le_bytes());
        grp.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        for (i, e) in entries.iter().enumerate() {
            grp.extend_from_slice(e);
            grp.extend_from_slice(&((i + 1) as u16).to_le_bytes());
        }
        let r = UpdateResourceW(
            h,
            RT_GROUP_ICON as *const u16,
            1 as usize as *const u16,
            0,
            grp.as_ptr() as *const core::ffi::c_void,
            grp.len() as u32,
        );
        if r == 0 {
            ok = false;
        }
    }
    let commit = EndUpdateResourceW(h, if ok { 0 } else { 1 });
    ok && commit != 0
}

/// 将当前程序复制为一个新 exe，并把 ico 写入副本。
/// 目的路径必须不存在；原运行中的 exe、系统重启队列和资源管理器状态都不修改。
pub fn export_custom_copy(
    ico_path: &str,
    destination: &std::path::Path,
) -> Result<String, String> {
    if !ico_path.to_lowercase().ends_with(".ico") {
        return Err("仅支持 .ico 同步到程序文件（png/jpg 仅用于窗口与托盘图标）".into());
    }
    if destination.exists() {
        return Err(format!("导出目标已存在，不覆盖：{}", destination.display()));
    }
    let ico = std::fs::read(ico_path).map_err(|e| format!("读 ico 失败: {}", e))?;
    if parse_ico(&ico).is_none() {
        return Err("ico 文件不合法，未创建导出文件".into());
    }
    let exe = std::env::current_exe().map_err(|e| format!("取 exe 路径失败: {}", e))?;
    if destination == exe {
        return Err("导出目标不能是当前运行的 exe".into());
    }
    if let Some(parent) = destination.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("创建导出目录失败: {}", e))?;
        }
    }
    let mut source = std::fs::File::open(&exe).map_err(|e| format!("读取当前 exe 失败: {}", e))?;
    let mut output = std::fs::OpenOptions::new().write(true).create_new(true).open(destination)
        .map_err(|e| format!("创建导出文件失败（不会覆盖已有文件）: {}", e))?;
    if let Err(e) = std::io::copy(&mut source, &mut output).and_then(|_| output.sync_all()) {
        drop(output);
        let _ = std::fs::remove_file(destination);
        return Err(format!("复制 exe 失败: {}", e));
    }
    drop(output);

    let patched = unsafe { patch_file(&destination.to_string_lossy(), &ico) };
    if !patched {
        let _ = std::fs::remove_file(destination);
        return Err("写入图标资源失败（ico 可能不合法）".into());
    }
    Ok(destination.to_string_lossy().into_owned())
}

/// 兼容旧调用名：不再修改运行中的 exe；请改用 `export_custom_copy`。
#[deprecated(note = "use export_custom_copy; current exe is never replaced automatically")]
pub fn sync_to_exe(_ico_path: &str) -> Result<String, String> {
    Err("已停用运行中 exe 的自动图标替换；请显式调用 export_custom_copy(icon, output.exe)".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icon_export_refuses_existing_destination() {
        let path = std::env::temp_dir().join(format!("srun-icon-export-test-{}", std::process::id()));
        std::fs::write(&path, b"do not replace").unwrap();
        let result = export_custom_copy("nonexistent.ico", &path);
        assert!(result.unwrap_err().contains("已存在"));
        assert_eq!(std::fs::read(&path).unwrap(), b"do not replace");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn bundled_icon_parses_without_out_of_bounds_reads() {
        assert!(parse_ico(include_bytes!("../icon.ico")).is_some());
        assert!(parse_ico(&[0; 6]).is_none());
    }
}
