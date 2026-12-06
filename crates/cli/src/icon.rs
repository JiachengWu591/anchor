//! 快捷方式的图标：存成数据目录 `icons\` 里的 .ico 文件。
//!
//! 微软商店装的应用（Claude、ChatGPT 桌面版）程序所在的目录名带版本号，应用一更新，旧目录就删了。
//! 快捷方式的图标要是直接指向程序，更新后就显示不出来，所以把图标复制一份出来；也可以换成自己的图片。

use crate::ps;
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use std::path::{Path, PathBuf};

/// 用自己的图片时存的尺寸。Windows 按显示需要挑最接近的一种。
const SIZES: [u32; 5] = [256, 48, 32, 24, 16];

/// .ico 里一项的前 8 字节：宽、高（256 写成 0）、颜色数、保留、色彩平面、位深。
type Head = [u8; 8];

/// 从程序（.exe 或 .dll）里取出第一组图标，各种尺寸都带上，拼成 .ico 文件。
pub fn from_exe(exe: &Path) -> Result<Vec<u8>> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{BOOL, FreeLibrary, HMODULE};
    use windows_sys::Win32::System::LibraryLoader::{
        EnumResourceNamesW, FindResourceW, LOAD_LIBRARY_AS_DATAFILE, LOAD_LIBRARY_AS_IMAGE_RESOURCE, LoadLibraryExW, LoadResource,
        LockResource, SizeofResource,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{RT_GROUP_ICON, RT_ICON};
    use windows_sys::core::PCWSTR;

    /// 资源名：整数编号，或者以 0 结尾的字符串。
    enum Name {
        Id(u16),
        Text(Vec<u16>),
    }

    /// 枚举回调：记下第一组图标的名字就停。名字指针只在回调里有效，所以复制出来。
    unsafe extern "system" fn first(_: HMODULE, _: PCWSTR, name: PCWSTR, out: isize) -> BOOL {
        let out = unsafe { &mut *(out as *mut Option<Name>) };
        *out = Some(if (name as usize) >> 16 == 0 {
            Name::Id(name as usize as u16)
        } else {
            let len = (0..).take_while(|&i| unsafe { *name.add(i) } != 0).count();
            let mut text = unsafe { std::slice::from_raw_parts(name, len) }.to_vec();
            text.push(0);
            Name::Text(text)
        });
        0
    }

    let path: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    // 只当数据文件读资源，不执行程序里的任何代码
    let module =
        unsafe { LoadLibraryExW(path.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE) };
    if module.is_null() {
        bail!("打不开 {}：{}", exe.display(), std::io::Error::last_os_error());
    }
    // 资源数据只在卸载之前有效，读到的都复制出来
    let read = |name: PCWSTR, kind: PCWSTR| -> Option<Vec<u8>> {
        unsafe {
            let res = FindResourceW(module, name, kind);
            if res.is_null() {
                return None;
            }
            let data = LockResource(LoadResource(module, res)) as *const u8;
            let len = SizeofResource(module, res) as usize;
            (!data.is_null() && len > 0).then(|| std::slice::from_raw_parts(data, len).to_vec())
        }
    };
    let mut name: Option<Name> = None;
    // 回调返回 FALSE 时枚举也返回 FALSE，不算失败；有没有找到看 name
    unsafe { EnumResourceNamesW(module, RT_GROUP_ICON, Some(first), &mut name as *mut Option<Name> as isize) };
    let ico = match &name {
        None => Err(anyhow!("{} 里没有图标", exe.display())),
        Some(n) => {
            let ptr: PCWSTR = match n {
                Name::Id(id) => *id as usize as PCWSTR,
                Name::Text(text) => text.as_ptr(),
            };
            read(ptr, RT_GROUP_ICON)
                .with_context(|| format!("读不了 {} 里的图标", exe.display()))
                .and_then(|group| from_group(&group, |id| read(id as usize as PCWSTR, RT_ICON)))
        }
    };
    unsafe { FreeLibrary(module) };
    ico
}

/// 程序资源里的一组图标（GRPICONDIR）加上它的各个图像，拼成 .ico 文件。
/// 组里每项 14 字节，最后 2 字节是图像的资源编号；拿不到的图像跳过。
fn from_group(group: &[u8], image: impl Fn(u16) -> Option<Vec<u8>>) -> Result<Vec<u8>> {
    let at = |i: usize| u16::from_le_bytes([group[i], group[i + 1]]);
    if group.len() < 6 || at(0) != 0 || at(2) != 1 {
        bail!("图标组的格式不对");
    }
    let count = at(4) as usize;
    if count == 0 || group.len() < 6 + 14 * count {
        bail!("图标组的格式不对（{count} 项，{} 字节）", group.len());
    }
    let entries: Vec<(Head, Vec<u8>)> = group[6..6 + 14 * count]
        .chunks_exact(14)
        .filter_map(|e| image(u16::from_le_bytes([e[12], e[13]])).map(|data| (e[..8].try_into().unwrap(), data)))
        .collect();
    if entries.is_empty() {
        bail!("图标组里的图像一个也读不到");
    }
    Ok(write_ico(&entries))
}

/// 写 .ico：文件头 6 字节，每项 16 字节（前 8 字节见 Head，接着是图像的长度和在文件里的位置），最后是图像本身。
fn write_ico(entries: &[(Head, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for v in [0u16, 1, entries.len() as u16] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    let mut offset = 6 + 16 * entries.len();
    for (head, data) in entries {
        out.extend_from_slice(head);
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(offset as u32).to_le_bytes());
        offset += data.len();
    }
    for (_, data) in entries {
        out.extend_from_slice(data);
    }
    out
}

/// 核对 .ico 文件：文件头对，至少一项，每项的图像都在文件里面。
fn check_ico(bytes: &[u8]) -> Result<()> {
    let u16_at = |i: usize| u16::from_le_bytes([bytes[i], bytes[i + 1]]);
    let u32_at = |i: usize| u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]) as usize;
    if bytes.len() < 6 || u16_at(0) != 0 || u16_at(2) != 1 {
        bail!("不是 .ico 文件");
    }
    let count = u16_at(4) as usize;
    if count == 0 || bytes.len() < 6 + 16 * count {
        bail!(".ico 文件不完整");
    }
    for k in 0..count {
        let e = 6 + 16 * k;
        let (len, offset) = (u32_at(e + 8), u32_at(e + 12));
        if len == 0 || offset.checked_add(len).is_none_or(|end| end > bytes.len()) {
            bail!(".ico 文件不完整：第 {} 个图像超出文件末尾", k + 1);
        }
    }
    Ok(())
}

/// 自己的图片。.ico 核对过后原样用；png、jpg、bmp、gif 用 Windows 自带的 System.Drawing 读，
/// 按原来的比例缩放、居中放进正方形（空出来的地方透明），存成几种尺寸的 PNG，再拼成 .ico。
pub fn from_image(file: &Path) -> Result<Vec<u8>> {
    let bytes = std::fs::read(file).with_context(|| format!("读不了 {}", file.display()))?;
    if bytes.starts_with(&[0, 0, 1, 0]) {
        check_ico(&bytes).with_context(|| format!("{} 不能当图标用", file.display()))?;
        return Ok(bytes);
    }
    let sizes = SIZES.map(|s| s.to_string()).join(",");
    let script = format!(
        "$ErrorActionPreference = 'Stop'\n\
         Add-Type -AssemblyName System.Drawing\n\
         $bytes = [IO.File]::ReadAllBytes({path})\n\
         try {{ $src = [Drawing.Image]::FromStream((New-Object IO.MemoryStream (,$bytes))) }}\n\
         catch {{ throw '不是 Windows 认得的图片格式（png、jpg、bmp、gif、ico）' }}\n\
         $attr = New-Object Drawing.Imaging.ImageAttributes\n\
         $attr.SetWrapMode([Drawing.Drawing2D.WrapMode]::TileFlipXY)\n\
         foreach ($n in @({sizes})) {{\n\
           $scale = [Math]::Min($n / $src.Width, $n / $src.Height)\n\
           $w = [Math]::Max(1, [int][Math]::Round($src.Width * $scale))\n\
           $h = [Math]::Max(1, [int][Math]::Round($src.Height * $scale))\n\
           $bmp = New-Object Drawing.Bitmap $n, $n, ([Drawing.Imaging.PixelFormat]::Format32bppArgb)\n\
           $g = [Drawing.Graphics]::FromImage($bmp)\n\
           $g.Clear([Drawing.Color]::Transparent)\n\
           $g.InterpolationMode = [Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic\n\
           $g.PixelOffsetMode = [Drawing.Drawing2D.PixelOffsetMode]::HighQuality\n\
           $g.CompositingQuality = [Drawing.Drawing2D.CompositingQuality]::HighQuality\n\
           $rect = New-Object Drawing.Rectangle ([int][Math]::Floor(($n - $w) / 2)), ([int][Math]::Floor(($n - $h) / 2)), $w, $h\n\
           $g.DrawImage($src, $rect, 0, 0, $src.Width, $src.Height, [Drawing.GraphicsUnit]::Pixel, $attr)\n\
           $g.Dispose()\n\
           $ms = New-Object IO.MemoryStream\n\
           $bmp.Save($ms, [Drawing.Imaging.ImageFormat]::Png)\n\
           $bmp.Dispose()\n\
           \"$n \" + [Convert]::ToBase64String($ms.ToArray())\n\
         }}\n\
         $src.Dispose()",
        path = ps::quote(&file.to_string_lossy()),
    );
    let out = ps::run_ok(&script).with_context(|| format!("{} 转不成图标", file.display()))?;
    let mut entries = Vec::new();
    for line in out.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let (size, b64) = line.split_once(' ').with_context(|| format!("看不懂转换的结果：{line:.40}"))?;
        let size: u32 = size.parse().with_context(|| format!("看不懂转换的结果：{line:.40}"))?;
        let png = base64::engine::general_purpose::STANDARD.decode(b64).context("看不懂转换的结果")?;
        entries.push((png_head(size), png));
    }
    if entries.len() != SIZES.len() {
        bail!("{} 转图标只得到 {} 种尺寸（应该是 {} 种）", file.display(), entries.len(), SIZES.len());
    }
    Ok(write_ico(&entries))
}

/// PNG 图像在 .ico 里的那一项：正方形、32 位色。
fn png_head(size: u32) -> Head {
    let side = if size >= 256 { 0 } else { size as u8 };
    let [p0, p1] = 1u16.to_le_bytes();
    let [b0, b1] = 32u16.to_le_bytes();
    [side, side, 0, 0, p0, p1, b0, b1]
}

/// 存进 dir，文件名是“名字-内容摘要.ico”。换了图标就换了文件名：Windows 按路径缓存图标，
/// 同一个文件名换了内容，桌面上可能还显示旧的。内容相同就不重写。
pub fn save(dir: &Path, name: &str, ico: &[u8]) -> Result<PathBuf> {
    std::fs::create_dir_all(dir).with_context(|| format!("建不了目录 {}", dir.display()))?;
    let path = dir.join(format!("{name}-{:08x}.ico", digest(ico)));
    if std::fs::read(&path).ok().as_deref() != Some(ico) {
        std::fs::write(&path, ico).with_context(|| format!("写不了 {}", path.display()))?;
    }
    Ok(path)
}

/// FNV-1a，取 32 位：只用来区分文件名，不防人改。
fn digest(bytes: &[u8]) -> u32 {
    let h = bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| (h ^ b as u64).wrapping_mul(0x0100_0000_01b3));
    (h ^ (h >> 32)) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    /// .ico 里每项的（宽、长度、位置）
    fn entries(ico: &[u8]) -> Vec<(u8, usize, usize)> {
        let n = u16::from_le_bytes([ico[4], ico[5]]) as usize;
        (0..n)
            .map(|k| {
                let e = &ico[6 + 16 * k..6 + 16 * (k + 1)];
                (e[0], u32::from_le_bytes(e[8..12].try_into().unwrap()) as usize, u32::from_le_bytes(e[12..16].try_into().unwrap()) as usize)
            })
            .collect()
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("anchor-icon-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// 宽 w、高 h 的 24 位 BMP，每个像素同一种颜色。
    fn bmp(w: u32, h: u32, rgb: [u8; 3]) -> Vec<u8> {
        let row = (w * 3).div_ceil(4) * 4;
        let size = 54 + row * h;
        let mut b = Vec::new();
        b.extend_from_slice(b"BM");
        for v in [size, 0, 54, 40] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&(w as i32).to_le_bytes());
        b.extend_from_slice(&(h as i32).to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&24u16.to_le_bytes());
        for v in [0u32, row * h, 2835, 2835, 0, 0] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        for _ in 0..h {
            let mut line: Vec<u8> = (0..w).flat_map(|_| [rgb[2], rgb[1], rgb[0]]).collect();
            line.resize(row as usize, 0);
            b.extend_from_slice(&line);
        }
        b
    }

    #[test]
    fn group_becomes_ico_with_offsets() {
        // 两项：48×48（编号 7）、16×16（编号 9）
        let mut group = vec![0, 0, 1, 0, 2, 0];
        group.extend_from_slice(&[48, 48, 0, 0, 1, 0, 32, 0, 3, 0, 0, 0, 7, 0]);
        group.extend_from_slice(&[16, 16, 0, 0, 1, 0, 32, 0, 3, 0, 0, 0, 9, 0]);
        let ico = from_group(&group, |id| match id {
            7 => Some(vec![1, 2, 3, 4, 5]),
            9 => Some(vec![6, 7]),
            _ => None,
        })
        .unwrap();
        assert_eq!(&ico[..6], &[0, 0, 1, 0, 2, 0]);
        assert_eq!(entries(&ico), vec![(48, 5, 38), (16, 2, 43)], "长度按实际图像算，不按组里写的");
        assert_eq!(&ico[38..], &[1, 2, 3, 4, 5, 6, 7]);
        check_ico(&ico).unwrap();

        let one = from_group(&group, |id| (id == 9).then(|| vec![6, 7])).unwrap();
        assert_eq!(entries(&one), vec![(16, 2, 22)], "读不到的图像跳过");
        assert!(from_group(&group, |_| None).is_err());
        assert!(from_group(&group[..20], |_| Some(vec![1])).is_err(), "项数和长度对不上");
        assert!(from_group(&[0, 0, 2, 0, 1, 0], |_| Some(vec![1])).is_err(), "类型 2 是光标");
    }

    #[test]
    fn broken_ico_is_rejected() {
        let ico = write_ico(&[(png_head(32), vec![9; 10])]);
        check_ico(&ico).unwrap();
        assert!(check_ico(&ico[..ico.len() - 1]).is_err(), "图像被截断");
        assert!(check_ico(&ico[..10]).is_err());
        assert!(check_ico(&[0, 0, 1, 0, 0, 0]).is_err(), "零项");
        assert!(check_ico(b"\x89PNG\r\n").is_err());
    }

    #[test]
    fn icon_from_a_system_dll() {
        let ico = from_exe(&crate::win::system32("shell32.dll")).unwrap();
        check_ico(&ico).unwrap();
        assert!(!entries(&ico).is_empty());

        let d = temp_dir("exe");
        let not_exe = d.join("x.exe");
        std::fs::write(&not_exe, b"not a program").unwrap();
        assert!(from_exe(&not_exe).is_err());
        assert!(from_exe(&d.join("missing.exe")).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn picture_becomes_square_pngs() {
        let d = temp_dir("img");
        // 不是正方形：按比例缩放，空出的地方透明
        let file = d.join("wide.bmp");
        std::fs::write(&file, bmp(30, 20, [255, 128, 0])).unwrap();
        let ico = from_image(&file).unwrap();
        check_ico(&ico).unwrap();
        let es = entries(&ico);
        assert_eq!(es.iter().map(|e| e.0).collect::<Vec<_>>(), vec![0, 48, 32, 24, 16], "256 写成 0");
        for ((_, len, offset), size) in es.iter().zip(SIZES) {
            let png = &ico[*offset..offset + len];
            assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
            let wh = |i: usize| u32::from_be_bytes(png[i..i + 4].try_into().unwrap());
            assert_eq!((wh(16), wh(20)), (size, size), "IHDR 里的宽高");
        }

        // .ico 原样用
        let given = d.join("given.ico");
        std::fs::write(&given, &ico).unwrap();
        assert_eq!(from_image(&given).unwrap(), ico);
        // 坏的 .ico、不是图片、没有这个文件
        std::fs::write(&given, &ico[..30]).unwrap();
        assert!(from_image(&given).is_err());
        let text = d.join("note.png");
        std::fs::write(&text, "hello").unwrap();
        assert!(format!("{:#}", from_image(&text).unwrap_err()).contains("不是 Windows 认得的图片格式"));
        assert!(from_image(&d.join("missing.png")).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn saved_name_follows_content() {
        let d = temp_dir("save");
        let a = save(&d.join("icons"), "claude-desktop", b"one").unwrap();
        assert_eq!(save(&d.join("icons"), "claude-desktop", b"one").unwrap(), a, "内容相同，文件名相同");
        let b = save(&d.join("icons"), "claude-desktop", b"two").unwrap();
        assert_ne!(a, b, "换了内容就换文件名");
        assert_eq!(std::fs::read(&a).unwrap(), b"one");
        assert_eq!(std::fs::read(&b).unwrap(), b"two");
        let name = a.file_name().unwrap().to_string_lossy().to_string();
        assert!(name.starts_with("claude-desktop-") && name.ends_with(".ico") && name.len() == "claude-desktop-".len() + 8 + 4, "{name}");
        let _ = std::fs::remove_dir_all(&d);
    }
}
