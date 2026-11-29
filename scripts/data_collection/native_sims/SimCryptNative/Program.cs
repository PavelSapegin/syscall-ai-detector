using System;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace SimCryptNative;

class Program
{
    static int Main(string[] args)
    {
        string targetDir = "";
        double delaySec = 0.0;
        string mode = "aes";
        string pace = "fast";
        bool cleanup = false;

        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] == "--target-dir" && i + 1 < args.Length) targetDir = args[++i];
            else if (args[i] == "--delay-sec" && i + 1 < args.Length) double.TryParse(args[++i], out delaySec);
            else if (args[i] == "--mode" && i + 1 < args.Length) mode = args[++i].ToLowerInvariant();
            else if (args[i] == "--pace" && i + 1 < args.Length) pace = args[++i].ToLowerInvariant();
            else if (args[i] == "--cleanup") cleanup = true;
        }

        if (string.IsNullOrWhiteSpace(targetDir) ||
            !targetDir.Contains("TrainSim_", StringComparison.OrdinalIgnoreCase))
        {
            Console.Error.WriteLine("Safety violation: --target-dir must contain 'TrainSim_'.");
            return 2;
        }

        if (cleanup)
        {
            if (Directory.Exists(targetDir))
                Directory.Delete(targetDir, recursive: true);
            return 0;
        }

        if (delaySec > 0)
            Thread.Sleep((int)(delaySec * 1000));

        if (!Directory.Exists(targetDir))
            return 1;

        int sleepMs = pace == "moderate" ? 25 : 2;
        string ext = mode == "gzip" ? ".crypted" : ".locked";
        using var aes = Aes.Create();
        aes.GenerateKey();
        aes.GenerateIV();

        foreach (var file in Directory.EnumerateFiles(targetDir, "*", SearchOption.TopDirectoryOnly))
        {
            if (file.EndsWith(".locked", StringComparison.OrdinalIgnoreCase) ||
                file.EndsWith(".crypted", StringComparison.OrdinalIgnoreCase) ||
                Path.GetFileName(file).Equals("README_RECOVER.txt", StringComparison.OrdinalIgnoreCase))
                continue;

            byte[] plain = File.ReadAllBytes(file);
            byte[] transformed;
            if (mode == "gzip")
            {
                using var ms = new MemoryStream();
                using (var gz = new GZipStream(ms, CompressionMode.Compress, leaveOpen: true))
                    gz.Write(plain, 0, plain.Length);
                transformed = ms.ToArray();
            }
            else
            {
                using var enc = aes.CreateEncryptor();
                transformed = enc.TransformFinalBlock(plain, 0, plain.Length);
            }

            string outPath = file + ext;
            File.WriteAllBytes(outPath, transformed);
            File.Delete(file);
            Thread.Sleep(sleepMs);
        }

        File.WriteAllText(
            Path.Combine(targetDir, "README_RECOVER.txt"),
            "TrainSim_ reversible simulation note.\n",
            Encoding.UTF8);
        return 0;
    }
}
