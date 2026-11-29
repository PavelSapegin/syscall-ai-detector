using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;

namespace BenignBackupTool;

class Program
{
    static int Main(string[] args)
    {
        string sourceDir = "";
        string destDir = "";
        double durationSec = 38.0;

        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] == "--source-dir" && i + 1 < args.Length) sourceDir = args[++i];
            else if (args[i] == "--dest-dir" && i + 1 < args.Length) destDir = args[++i];
            else if (args[i] == "--duration-sec" && i + 1 < args.Length) double.TryParse(args[++i], out durationSec);
        }

        if (string.IsNullOrWhiteSpace(sourceDir) || string.IsNullOrWhiteSpace(destDir))
        {
            Console.Error.WriteLine("Both --source-dir and --dest-dir are required.");
            return 2;
        }
        if (!destDir.Contains("ValidTrain_", StringComparison.OrdinalIgnoreCase))
        {
            Console.Error.WriteLine("Safety violation: --dest-dir must contain 'ValidTrain_'.");
            return 2;
        }

        Directory.CreateDirectory(destDir);
        var sw = Stopwatch.StartNew();
        int round = 0;

        while (sw.Elapsed.TotalSeconds < durationSec)
        {
            round++;
            var manifest = new List<object>();
            if (Directory.Exists(sourceDir))
            {
                foreach (var file in Directory.EnumerateFiles(sourceDir, "*", SearchOption.AllDirectories))
                {
                    if (sw.Elapsed.TotalSeconds >= durationSec) break;
                    string rel = Path.GetRelativePath(sourceDir, file);
                    string target = Path.Combine(destDir, rel);
                    Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                    File.Copy(file, target, overwrite: true);

                    byte[] data = File.ReadAllBytes(target);
                    string hash = Convert.ToHexString(SHA256.HashData(data));
                    manifest.Add(new { file = rel, bytes = data.Length, sha256 = hash, round });
                    Thread.Sleep(50);
                }
            }
            string manifestPath = Path.Combine(destDir, "backup_manifest.json");
            File.WriteAllText(manifestPath, JsonSerializer.Serialize(manifest), Encoding.UTF8);
            Thread.Sleep(500);
        }
        return 0;
    }
}
