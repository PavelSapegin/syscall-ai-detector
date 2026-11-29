using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Threading;

namespace BenignReportIndexer;

class Program
{
    static int Main(string[] args)
    {
        string sourceDir = "";
        double durationSec = 38.0;

        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] == "--source-dir" && i + 1 < args.Length) sourceDir = args[++i];
            else if (args[i] == "--duration-sec" && i + 1 < args.Length) double.TryParse(args[++i], out durationSec);
        }

        string tempOut = Path.Combine(Path.GetTempPath(), "ValidTrain_Indexer");
        string appDataOut = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "ValidTrain_Indexer");
        Directory.CreateDirectory(tempOut);
        Directory.CreateDirectory(appDataOut);

        var sw = Stopwatch.StartNew();
        int iteration = 0;

        while (sw.Elapsed.TotalSeconds < durationSec)
        {
            iteration++;
            int count = 0;
            long totalBytes = 0;
            if (!string.IsNullOrWhiteSpace(sourceDir) && Directory.Exists(sourceDir))
            {
                foreach (var file in Directory.EnumerateFiles(sourceDir, "*", SearchOption.AllDirectories))
                {
                    count++;
                    totalBytes += new FileInfo(file).Length;
                }
            }

            var report = new Dictionary<string, object>
            {
                ["iteration"] = iteration,
                ["files"] = count,
                ["total_bytes"] = totalBytes,
                ["timestamp_utc"] = DateTime.UtcNow.ToString("O")
            };
            string json = JsonSerializer.Serialize(report);
            File.WriteAllText(Path.Combine(tempOut, $"index_{iteration:D4}.json"), json, Encoding.UTF8);
            File.WriteAllText(
                Path.Combine(appDataOut, $"summary_{iteration:D4}.csv"),
                $"iteration,files,bytes\n{iteration},{count},{totalBytes}\n",
                Encoding.UTF8);
            Thread.Sleep(1000);
        }
        return 0;
    }
}
