using System.Buffers.Binary;
using System.Formats.Tar;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace WPO.Linux;

public sealed record Rm940InitramfsResult(
    String Path,
    Int64 Bytes,
    String Sha256,
    String BusyBoxSha256,
    String Profile,
    String[] ModulesLoaded);

public static class Rm940Initramfs
{
    private static readonly String[] FirstBootModules =
    [
        "drm_sysfb_helper",
        "drm_shmem_helper",
        "simpledrm",
        "libcomposite",
        "u_serial",
        "usb_f_acm",
        "u_ether",
        "usb_f_ncm"
    ];

    private static readonly String[] HardwareTestModules =
    [
        "drm_sysfb_helper",
        "drm_shmem_helper",
        "simpledrm",
        "libcomposite",
        "u_serial",
        "usb_f_acm",
        "u_ether",
        "usb_f_ncm",
        "evdev",
        "leds-qcom-lpg",
        "rmi_core",
        "rmi_i2c",
        "pm8941-pwrkey",
        "qcom-vadc-common",
        "qcom-spmi-vadc",
        "tsl2772",
        "fat",
        "vfat",
        "qcom_common",
        "qcom_pil_info",
        "qcom_q6v5",
        "qcom_q6v5_pas",
        "qcom_q6v5_mss",
        "qcom_wcnss_pil",
        "qrtr",
        "qrtr-smd",
        "qmi_helpers",
        "sns_smgr",
        "qcom_smgr",
        "qcom_smgr_accel",
        "qcom_smgr_gyro",
        "qcom_smgr_mag",
        "qcom_smgr_prox",
        "cfg80211",
        "mac80211",
        "wcn36xx"
    ];

    private sealed record UnpackedModule(String Name, Byte[] ElfBytes, String[] Depends);

    public static Rm940InitramfsResult Build(
        String busyBoxPath,
        String modulesTarPath,
        String destination,
        String profile = "firstboot",
        String? overlayDirectory = null)
    {
        String normalizedProfile = profile.Trim().ToLowerInvariant();
        if (normalizedProfile is not ("firstboot" or "hwtest" or "metro"))
            throw new ArgumentException("Profile must be firstboot, hwtest or metro.", nameof(profile));

        String output = Path.GetFullPath(destination);
        if (Path.Exists(output)) throw new IOException("Choose a new initramfs output path.");

        Byte[] busyBox = File.ReadAllBytes(Path.GetFullPath(busyBoxPath));
        ValidateStaticArmElf(busyBox);

        String[] rootTargets = normalizedProfile == "firstboot" ? FirstBootModules : HardwareTestModules;
        UnpackedModule[] modules = ExtractModulesInLoadOrder(Path.GetFullPath(modulesTarPath), rootTargets);

        String? parent = Path.GetDirectoryName(output);
        if (!String.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
        String stage = output + "." + Guid.NewGuid().ToString("N") + ".partial";
        try
        {
            using (FileStream file = new FileStream(stage, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                using (GZipStream archive = new GZipStream(file, CompressionLevel.Optimal, leaveOpen: true))
                {
                    UInt32 inode = 0;
                    HashSet<String> createdDirs = new HashSet<String>(StringComparer.Ordinal);
                    void EnsureDir(String dirPath)
                    {
                        String clean = dirPath.Trim('/');
                        if (clean.Length == 0) return;
                        String[] segments = clean.Split('/');
                        String current = String.Empty;
                        foreach (String seg in segments)
                        {
                            current = current.Length == 0 ? seg : current + "/" + seg;
                            if (createdDirs.Add(current))
                                WriteEntry(archive, ++inode, current, 0x41ED, []);
                        }
                    }

                    foreach (String dir in new String[]
                    {
                        "bin", "sbin", "usr/bin", "usr/sbin", "dev", "dev/pts", "etc", "etc/init.d",
                        "lib", "lib/firmware", "lib/modules/6.16.12", "proc", "sys", "tmp", "run", "mnt", "data"
                    })
                    {
                        EnsureDir(dir);
                    }

                    WriteEntry(archive, ++inode, "dev/console", 0x2180, [], 5, 1);
                    WriteEntry(archive, ++inode, "dev/null", 0x21B6, [], 1, 3);
                    WriteEntry(archive, ++inode, "bin/busybox", 0x81ED, busyBox);
                    foreach (String applet in new String[]
                    {
                        "sh", "ash", "cat", "cp", "dd", "dmesg", "echo", "grep", "ls", "mkdir",
                        "mknod", "mount", "mv", "nc", "ps", "rm", "sed", "sleep", "sync", "tar", "tr", "umount", "uname"
                    })
                    {
                        WriteEntry(archive, ++inode, "bin/" + applet, 0xA1FF, "busybox"u8);
                    }
                    foreach (String sbinApplet in new String[]
                    {
                        "getty", "halt", "ifconfig", "init", "insmod", "ip", "lsmod", "mdev", "poweroff", "reboot", "rmmod", "telnetd"
                    })
                    {
                        WriteEntry(archive, ++inode, "sbin/" + sbinApplet, 0xA1FF, "../bin/busybox"u8);
                    }
                    WriteEntry(archive, ++inode, "init", 0xA1FF, "bin/busybox"u8);

                    foreach (UnpackedModule mod in modules)
                    {
                        WriteEntry(archive, ++inode, $"lib/modules/6.16.12/{mod.Name}.ko", 0x81A4, mod.ElfBytes);
                    }

                    String rcScript = BuildRcScript(normalizedProfile, modules.Select(m => m.Name).ToArray());
                    WriteEntry(archive, ++inode, "etc/init.d/rcS", 0x81ED, AsciiLines(rcScript));
                    WriteEntry(archive, ++inode, "etc/inittab", 0x81A4, AsciiLines(BuildInittab(normalizedProfile)));
                    WriteEntry(archive, ++inode, "bin/wpo-report", 0x81ED, AsciiLines(ReportScript));
                    WriteEntry(archive, ++inode, "bin/wpo-hwtest", 0x81ED, AsciiLines(HardwareTestScript));

                    if (!String.IsNullOrWhiteSpace(overlayDirectory))
                    {
                        String overlayRoot = Path.GetFullPath(overlayDirectory);
                        if (!Directory.Exists(overlayRoot))
                            throw new DirectoryNotFoundException($"Overlay directory not found: {overlayRoot}");
                        foreach (String hostFile in Directory.EnumerateFiles(overlayRoot, "*", SearchOption.AllDirectories).Order(StringComparer.Ordinal))
                        {
                            String rel = Path.GetRelativePath(overlayRoot, hostFile).Replace('\\', '/').TrimStart('/');
                            Int32 slash = rel.LastIndexOf('/');
                            if (slash > 0) EnsureDir(rel[..slash]);
                            Boolean isExec = rel.StartsWith("bin/", StringComparison.Ordinal) ||
                                rel.StartsWith("sbin/", StringComparison.Ordinal) ||
                                rel.StartsWith("usr/bin/", StringComparison.Ordinal) ||
                                rel.StartsWith("usr/sbin/", StringComparison.Ordinal) ||
                                rel.EndsWith(".sh", StringComparison.Ordinal);
                            WriteEntry(archive, ++inode, rel, isExec ? 0x81EDU : 0x81A4U, File.ReadAllBytes(hostFile));
                        }
                    }

                    WriteEntry(archive, ++inode, "TRAILER!!!", 0, []);
                }
                file.Flush(flushToDisk: true);
            }

            Rm940InitramfsResult result;
            using (FileStream finished = File.OpenRead(stage))
            {
                result = new Rm940InitramfsResult(
                    output,
                    finished.Length,
                    Convert.ToHexString(SHA256.HashData(finished)),
                    Convert.ToHexString(SHA256.HashData(busyBox)),
                    normalizedProfile,
                    modules.Select(m => m.Name).ToArray());
            }
            File.Move(stage, output);
            return result;
        }
        finally
        {
            File.Delete(stage);
        }
    }

    private static UnpackedModule[] ExtractModulesInLoadOrder(String tarPath, String[] requested)
    {
        Dictionary<String, UnpackedModule> available = new Dictionary<String, UnpackedModule>(StringComparer.Ordinal);
        using (FileStream fs = File.OpenRead(tarPath))
        using (TarReader reader = new TarReader(fs))
        {
            TarEntry? entry;
            while ((entry = reader.GetNextEntry()) != null)
            {
                if (entry.DataStream == null || !entry.Name.EndsWith(".ko.zst", StringComparison.Ordinal))
                    continue;
                String fileName = Path.GetFileName(entry.Name);
                String modName = fileName[..^".ko.zst".Length];
                using ZstandardStream zstd = new ZstandardStream(entry.DataStream, CompressionMode.Decompress, leaveOpen: true);
                using MemoryStream raw = new MemoryStream();
                zstd.CopyTo(raw);
                Byte[] elf = raw.ToArray();
                available[modName] = new UnpackedModule(modName, elf, ParseModinfoDepends(elf));
            }
        }

        List<UnpackedModule> ordered = new List<UnpackedModule>();
        HashSet<String> visited = new HashSet<String>(StringComparer.Ordinal);
        HashSet<String> visiting = new HashSet<String>(StringComparer.Ordinal);

        void Visit(String target)
        {
            if (visited.Contains(target)) return;
            if (!visiting.Add(target)) throw new InvalidDataException($"Cyclic module dependency on {target}.");
            UnpackedModule? module = ResolveModule(available, target);
            if (module == null)
                throw new InvalidDataException($"Kernel module '{target}' was not found in {Path.GetFileName(tarPath)}.");
            foreach (String dep in module.Depends)
                Visit(dep);
            visiting.Remove(target);
            if (visited.Add(module.Name))
            {
                visited.Add(target);
                ordered.Add(module);
            }
        }

        foreach (String item in requested)
            Visit(item);

        return ordered.ToArray();
    }

    private static UnpackedModule? ResolveModule(Dictionary<String, UnpackedModule> available, String name)
    {
        if (available.TryGetValue(name, out UnpackedModule? exact)) return exact;
        String altHyphen = name.Replace('_', '-');
        if (available.TryGetValue(altHyphen, out UnpackedModule? hyph)) return hyph;
        String altUnder = name.Replace('-', '_');
        if (available.TryGetValue(altUnder, out UnpackedModule? under)) return under;
        return null;
    }

    private static String[] ParseModinfoDepends(Byte[] elf)
    {
        String latin = Encoding.Latin1.GetString(elf);
        Int32 start = 0;
        while (start < latin.Length)
        {
            Int32 idx = latin.IndexOf("depends=", start, StringComparison.Ordinal);
            if (idx < 0) break;
            if (idx == 0 || latin[idx - 1] == '\0')
            {
                Int32 end = latin.IndexOf('\0', idx);
                String val = (end >= 0 ? latin[(idx + 8)..end] : latin[(idx + 8)..]).Trim();
                return val.Length == 0 ? [] : val.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            }
            start = idx + 8;
        }
        return [];
    }

    private static String BuildRcScript(String profile, String[] modules)
    {
        StringBuilder sb = new StringBuilder();
        sb.AppendLine("#!/bin/sh");
        sb.AppendLine("export PATH=/sbin:/bin:/usr/sbin:/usr/bin");
        sb.AppendLine("/bin/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null || true");
        sb.AppendLine("/bin/busybox mkdir -p /dev/pts /sys/kernel/config");
        sb.AppendLine("/bin/busybox mount -t devpts devpts /dev/pts 2>/dev/null || true");
        sb.AppendLine("/bin/busybox mount -t proc proc /proc");
        sb.AppendLine("/bin/busybox mount -t sysfs sysfs /sys");
        sb.AppendLine("/bin/busybox mount -t configfs configfs /sys/kernel/config 2>/dev/null || true");
        sb.AppendLine("/bin/busybox mount -t tmpfs tmpfs /tmp");
        sb.AppendLine("/bin/busybox mount -t tmpfs tmpfs /run");
        sb.AppendLine("echo /sbin/mdev > /proc/sys/kernel/hotplug 2>/dev/null || true");
        sb.AppendLine("/sbin/mdev -s 2>/dev/null || true");

        // Load display and USB gadget modules first so screen & USB come up immediately
        foreach (String early in new String[] { "drm_sysfb_helper", "drm_shmem_helper", "simpledrm", "libcomposite", "u_serial", "usb_f_acm", "u_ether", "usb_f_ncm" })
        {
            if (modules.Contains(early, StringComparer.Ordinal))
                sb.AppendLine($"/sbin/insmod /lib/modules/6.16.12/{early}.ko 2>>/tmp/modload.log || true");
        }
        sb.AppendLine("/sbin/mdev -s 2>/dev/null || true");

        // Configure USB Composite Gadget (CDC ACM ttyGS0 + CDC NCM usb0)
        sb.AppendLine("""
            if [ -d /sys/kernel/config/usb_gadget ]; then
              cd /sys/kernel/config/usb_gadget
              mkdir -p g1 && cd g1
              echo 0x1d6b > idVendor
              echo 0x0104 > idProduct
              echo 0x0100 > bcdDevice
              echo 0x0200 > bcdUSB
              echo 0xEF > bDeviceClass
              echo 0x02 > bDeviceSubClass
              echo 0x01 > bDeviceProtocol
              mkdir -p strings/0x409
              echo "WPO-RM940-0001" > strings/0x409/serialnumber
              echo "WindowsPhoneOnline" > strings/0x409/manufacturer
              echo "WPO Lumia 1520 Linux" > strings/0x409/product
              mkdir -p configs/c.1/strings/0x409
              echo "ACM+NCM" > configs/c.1/strings/0x409/configuration
              echo 500 > configs/c.1/MaxPower
              mkdir -p functions/acm.usb0
              mkdir -p functions/ncm.usb0
              echo "02:15:20:00:00:02" > functions/ncm.usb0/host_addr 2>/dev/null || true
              echo "02:15:20:00:00:01" > functions/ncm.usb0/dev_addr 2>/dev/null || true
              ln -sf functions/acm.usb0 configs/c.1/
              ln -sf functions/ncm.usb0 configs/c.1/
              UDC_NAME="$(ls /sys/class/udc | head -n 1)"
              if [ -n "$UDC_NAME" ]; then
                echo "$UDC_NAME" > UDC
              fi
              cd /
            fi
            /sbin/mdev -s 2>/dev/null || true
            /sbin/ifconfig lo 127.0.0.1 up 2>/dev/null || true
            /sbin/ifconfig usb0 172.16.42.1 netmask 255.255.255.0 up 2>/dev/null || true
            /sbin/telnetd -l /bin/sh -p 2323 2>/dev/null || true
            """.ReplaceLineEndings("\n"));

        if (profile != "firstboot")
        {
            // Load remaining hardware drivers (touch, powerkey, VADC, light/prox, filesystem; keep remoteproc manual in hwtest so logs are clean & controlled)
            foreach (String mod in modules)
            {
                if (mod is "drm_sysfb_helper" or "drm_shmem_helper" or "simpledrm" or "libcomposite" or "u_serial" or "usb_f_acm" or "u_ether" or "usb_f_ncm")
                    continue;
                if (mod is "qcom_q6v5_pas" or "qcom_q6v5_mss" or "qcom_wcnss_pil" or "wcn36xx")
                    continue;
                if (profile == "metro" && mod is "leds-qcom-lpg")
                    continue;
                sb.AppendLine($"/sbin/insmod /lib/modules/6.16.12/{mod}.ko 2>>/tmp/modload.log || true");
            }
            if (profile == "metro")
            {
                sb.AppendLine("""
                    if [ -f /lib/modules/6.16.12/wpo_rm940_kpdbl.ko ]; then
                      /sbin/insmod /lib/modules/6.16.12/wpo_rm940_kpdbl.ko 2>>/tmp/modload.log || true
                    else
                      /sbin/insmod /lib/modules/6.16.12/leds-qcom-lpg.ko 2>>/tmp/modload.log || true
                    fi
                    """.ReplaceLineEndings("\n"));
            }
            sb.AppendLine("/sbin/mdev -s 2>/dev/null || true");
            sb.AppendLine("""
                for LED in /sys/class/leds/*kbd_backlight*; do
                  [ -e "$LED/brightness" ] && echo 255 > "$LED/brightness" 2>/dev/null || true
                done
                """.ReplaceLineEndings("\n"));
        }

        if (profile == "metro")
        {
            sb.AppendLine("""
                /sbin/insmod /lib/modules/6.16.12/qcom_q6v5_pas.ko 2>>/tmp/modload.log || true
                if [ -b /dev/mmcblk0p28 ]; then
                  /bin/mount -t ext2 -o rw,noatime /dev/mmcblk0p28 /data 2>/dev/null || /bin/mount -t ext4 -o rw,noatime /dev/mmcblk0p28 /data 2>/dev/null || true
                fi
                """.ReplaceLineEndings("\n"));
        }

        sb.AppendLine("MODEL_STR=\"$(/bin/tr -d '\\0' < /proc/device-tree/model 2>/dev/null)\"");
        sb.AppendLine("{");
        sb.AppendLine("  echo \"=== WPO RM-940 BOOT REPORT ===\"");
        sb.AppendLine("  echo \"PROFILE: " + profile + "\"");
        sb.AppendLine("  echo \"UNAME: $(/bin/uname -a)\"");
        sb.AppendLine("  echo \"MODEL: $MODEL_STR\"");
        sb.AppendLine("  echo \"CMDLINE: $(/bin/cat /proc/cmdline)\"");
        sb.AppendLine("  echo \"WPO early userspace ready\"");
        sb.AppendLine("  echo \"=== DMESG ===\"");
        sb.AppendLine("  /bin/dmesg");
        sb.AppendLine("} > /tmp/wpo-boot-report.txt");
        sb.AppendLine("""
            for CON in /dev/console /dev/tty0; do
              if [ -c "$CON" ]; then
                {
                  echo ""
                  /bin/uname -a
                  echo "Model: $MODEL_STR"
                  echo "USB: ACM /dev/ttyGS0 + NCM 172.16.42.1:2323"
                  echo "WPO early userspace ready"
                } > "$CON" 2>/dev/null || true
              fi
            done
            """.ReplaceLineEndings("\n"));

        if (profile == "metro")
        {
            sb.AppendLine("""
                if [ -x /usr/bin/wpo-metro-ui ]; then
                  echo 0 > /sys/class/vtconsole/vtcon1/bind 2>/dev/null || true
                  /usr/bin/wpo-metro-ui >/tmp/metro-ui.log 2>&1 &
                fi
                """.ReplaceLineEndings("\n"));
        }

        return sb.ToString();
    }

    private static String BuildInittab(String profile) => """
        ::sysinit:/etc/init.d/rcS
        ttyGS0::respawn:/sbin/getty -n -l /bin/sh -L 115200 ttyGS0 vt100
        ::askfirst:-/bin/sh
        ::shutdown:/bin/busybox umount -a -r
        """;

    private const String ReportScript = """
        #!/bin/sh
        echo "=== BEGIN WPO REPORT ==="
        /bin/cat /tmp/wpo-boot-report.txt
        echo "=== END WPO REPORT ==="
        """;

    private const String HardwareTestScript = """
        #!/bin/sh
        echo "=== BEGIN WPO HWTEST ==="
        echo "--- UNAME & MODEL ---"
        /bin/uname -a
        echo "DT_MODEL=$(/bin/tr -d '\0' < /proc/device-tree/model 2>/dev/null)"
        echo "--- DISPLAY & BACKLIGHT ---"
        ls -l /dev/fb* /dev/dri/* 2>/dev/null
        cat /sys/class/graphics/fb0/name /sys/class/graphics/fb0/virtual_size /sys/class/graphics/fb0/bits_per_pixel /sys/class/graphics/fb0/stride 2>/dev/null
        for BL in /sys/class/backlight/*; do
          [ -e "$BL" ] || continue
          echo "BL_DEV=$BL max=$(cat $BL/max_brightness) cur=$(cat $BL/brightness)"
          echo 512 > "$BL/brightness" 2>/dev/null && sleep 1 && echo "BL_512=$(cat $BL/brightness)"
          echo 2500 > "$BL/brightness" 2>/dev/null && echo "BL_2500=$(cat $BL/brightness)"
        done
        echo "--- INPUT & TOUCHSCREEN ---"
        cat /proc/bus/input/devices 2>/dev/null
        grep -E "rmi|gpio|pon|resin|pwrkey" /proc/interrupts 2>/dev/null
        echo "--- STORAGE (eMMC & SD) ---"
        cat /proc/partitions 2>/dev/null
        for P in /sys/block/mmcblk0/mmcblk0p*; do
          [ -e "$P" ] || continue
          echo "$(basename $P): start=$(cat $P/start) sectors=$(cat $P/size) name=$(grep PARTNAME $P/uevent | cut -d= -f2)"
        done
        echo "--- POWER SUPPLY & ADC & IIO SENSORS ---"
        for PS in /sys/class/power_supply/*; do
          [ -e "$PS" ] || continue
          echo "PS=$(basename $PS)"
          cat "$PS/uevent" 2>/dev/null
        done
        for IIO in /sys/bus/iio/devices/iio:device*; do
          [ -e "$IIO" ] || continue
          echo "IIO=$(basename $IIO) name=$(cat $IIO/name 2>/dev/null)"
          for CH in "$IIO"/in_*_input "$IIO"/in_*_raw; do
            [ -e "$CH" ] && echo "  $(basename $CH)=$(cat $CH 2>/dev/null)"
          done
        done
        echo "--- REMOTEPROC (ADSP / WCNSS / MSS) ---"
        /sbin/insmod /lib/modules/6.16.12/qcom_q6v5_pas.ko 2>/dev/null || true
        /sbin/insmod /lib/modules/6.16.12/qcom_wcnss_pil.ko 2>/dev/null || true
        /sbin/insmod /lib/modules/6.16.12/qcom_q6v5_mss.ko 2>/dev/null || true
        /sbin/insmod /lib/modules/6.16.12/wcn36xx.ko 2>/dev/null || true
        sleep 2
        for RP in /sys/class/remoteproc/remoteproc*; do
          [ -e "$RP" ] || continue
          echo "RP=$(basename $RP) name=$(cat $RP/name 2>/dev/null) state=$(cat $RP/state 2>/dev/null) fw=$(cat $RP/firmware 2>/dev/null)"
          if [ "$(cat $RP/state 2>/dev/null)" = "offline" ]; then
            echo start > "$RP/state" 2>&1 || true
            sleep 2
            echo "  after_start=$(cat $RP/state 2>/dev/null)"
          fi
        done
        sleep 1
        for IIO in /sys/bus/iio/devices/iio:device*; do
          [ -e "$IIO" ] || continue
          echo "POST_ADSP_IIO=$(basename $IIO) name=$(cat $IIO/name 2>/dev/null)"
        done
        ip -o link show 2>/dev/null
        dmesg | tail -n 80
        echo "=== END WPO HWTEST ==="
        """;

    private static Byte[] AsciiLines(String content) =>
        Encoding.ASCII.GetBytes(content.ReplaceLineEndings("\n").Trim() + "\n");

    private static void WriteEntry(
        Stream archive,
        UInt32 inode,
        String path,
        UInt32 mode,
        ReadOnlySpan<Byte> data,
        UInt32 deviceMajor = 0,
        UInt32 deviceMinor = 0)
    {
        Byte[] name = Encoding.ASCII.GetBytes(path + "\0");
        UInt32 links = (mode & 0xF000U) == 0x4000U ? 2U : 1U;
        String header = FormattableString.Invariant(
            $"070701{inode:X8}{mode:X8}{0:X8}{0:X8}{links:X8}{0:X8}{data.Length:X8}{0:X8}{0:X8}{deviceMajor:X8}{deviceMinor:X8}{name.Length:X8}{0:X8}");
        archive.Write(Encoding.ASCII.GetBytes(header));
        archive.Write(name);
        ReadOnlySpan<Byte> padding = [0, 0, 0];
        archive.Write(padding[..(-(header.Length + name.Length) & 3)]);
        archive.Write(data);
        archive.Write(padding[..(-data.Length & 3)]);
    }

    private static void ValidateStaticArmElf(ReadOnlySpan<Byte> elf)
    {
        if (elf.Length < 52 || !elf[..4].SequenceEqual("\u007fELF"u8) || !elf.Slice(4, 3).SequenceEqual(new Byte[] { 1, 1, 1 }) ||
            BinaryPrimitives.ReadUInt16LittleEndian(elf[16..]) != 2 ||
            BinaryPrimitives.ReadUInt16LittleEndian(elf[18..]) != 40)
            throw new InvalidDataException("Expected a static 32-bit ARM ELF executable.");
        UInt32 phOff = BinaryPrimitives.ReadUInt32LittleEndian(elf[28..]);
        UInt16 phSize = BinaryPrimitives.ReadUInt16LittleEndian(elf[42..]);
        UInt16 phCount = BinaryPrimitives.ReadUInt16LittleEndian(elf[44..]);
        for (Int32 index = 0; index < phCount; index++)
        {
            UInt32 pType = BinaryPrimitives.ReadUInt32LittleEndian(elf.Slice(checked((Int32)phOff + index * phSize), phSize));
            if (pType is 2U or 3U)
                throw new InvalidDataException("BusyBox binary must be statically linked.");
        }
    }
}
