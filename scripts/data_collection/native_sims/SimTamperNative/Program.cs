using System;
using System.Diagnostics;
using System.Runtime.Versioning;
using System.Threading;
using Microsoft.Win32;

namespace SimTamperNative;

[SupportedOSPlatform("windows")]
class Program
{
    private const string DefenderPolicyPath = @"Software\Policies\Microsoft\Windows Defender";

    static int Main(string[] args)
    {
        double delaySec = 0.0;
        bool cleanup = false;

        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] == "--delay-sec" && i + 1 < args.Length) double.TryParse(args[++i], out delaySec);
            else if (args[i] == "--cleanup") cleanup = true;
        }

        if (cleanup)
        {
            using var k = Registry.CurrentUser.OpenSubKey(DefenderPolicyPath, writable: true);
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

        using (var key = Registry.CurrentUser.CreateSubKey(DefenderPolicyPath))
        {
            key.SetValue("TrainSim_Policy", 1, RegistryValueKind.DWord);
        }

        foreach (var cmd in new[] { "sc query WinDefend", "tasklist", "vssadmin list shadows" })
        {
            var psi = new ProcessStartInfo("cmd.exe", $"/c {cmd}")
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            using var proc = Process.Start(psi);
            proc?.WaitForExit(5000);
        }
        return 0;
    }
}
