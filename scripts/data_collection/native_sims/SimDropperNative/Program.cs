using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.Versioning;
using System.Text;
using System.Threading;
using Microsoft.Win32;

namespace SimDropperNative;

[SupportedOSPlatform("windows")]
class Program
{
    private const string RunOnceKey = @"Software\Microsoft\Windows\CurrentVersion\RunOnce";

    static int Main(string[] args)
    {
        double delaySec = 0.0;
        string dropRoot = "temp";
        string persistence = "runonce";
        bool cleanup = false;

        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] == "--delay-sec" && i + 1 < args.Length) double.TryParse(args[++i], out delaySec);
            else if (args[i] == "--drop-root" && i + 1 < args.Length) dropRoot = args[++i].ToLowerInvariant();
            else if (args[i] == "--persistence" && i + 1 < args.Length) persistence = args[++i].ToLowerInvariant();
            else if (args[i] == "--cleanup") cleanup = true;
        }

        string baseFolder = dropRoot == "appdata"
            ? Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData)
            : Path.GetTempPath();
        string workDir = Path.Combine(baseFolder, "TrainSim_Dropper");
        string startupFile = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Startup),
            "TrainSim_DropStartup.bat");

        if (cleanup)
        {
            if (Directory.Exists(workDir)) Directory.Delete(workDir, recursive: true);
            if (File.Exists(startupFile)) File.Delete(startupFile);
            using var k = Registry.CurrentUser.OpenSubKey(RunOnceKey, writable: true);
            if (k != null)
            {
                foreach (var name in k.GetValueNames())
                {
                    if (name.StartsWith("TrainSim_", StringComparison.OrdinalIgnoreCase))
                        k.DeleteValue(name, throwOnMissingValue: false);
                }
            }
            return 0;
        }

        if (delaySec > 0)
            Thread.Sleep((int)(delaySec * 1000));

        Directory.CreateDirectory(workDir);
        string b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("@echo off\r\necho TrainSim_Dropper\r\n"));
        byte[] decoded = Convert.FromBase64String(b64);

        string batPath = Path.Combine(workDir, "TrainSim_stage.bat");
        string ps1Path = Path.Combine(workDir, "TrainSim_stage.ps1");
        string fakeExe = Path.Combine(workDir, "TrainSim_bin.exe");
        File.WriteAllBytes(batPath, decoded);
        File.WriteAllText(ps1Path, "Write-Output 'TrainSim_PS1'\n", Encoding.UTF8);
        File.WriteAllBytes(fakeExe, decoded);

        if (persistence == "startup")
        {
            Directory.CreateDirectory(Path.GetDirectoryName(startupFile)!);
            File.WriteAllBytes(startupFile, decoded);
        }
        else
        {
            using var key = Registry.CurrentUser.CreateSubKey(RunOnceKey);
            key.SetValue("TrainSim_DropRunOnce", $"cmd.exe /c rem {batPath}");
        }

        var psi = new ProcessStartInfo("cmd.exe", "/c whoami & ipconfig")
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardOutput = true,
        };
        using var proc = Process.Start(psi);
        proc?.WaitForExit(5000);
        return 0;
    }
}
