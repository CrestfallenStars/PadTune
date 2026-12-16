using System;
using System.IO;
using System.Security.Cryptography;

class KeyScan
{
    static double Entropy(byte[] b, int len)
    {
        int[] c = new int[256];
        for (int i = 0; i < len; i++) c[b[i]]++;
        double e = 0;
        for (int i = 0; i < 256; i++) if (c[i] > 0) { double p = (double)c[i] / len; e -= p * Math.Log(p, 2); }
        return e;
    }

    static void Main(string[] args)
    {
        byte[] fw = File.ReadAllBytes(args[0]);
        byte[] dll = File.ReadAllBytes(args[1]);
        int sample = Math.Min(1024, fw.Length);
        byte[] buf = new byte[sample];
        int hits = 0;
        var aes = Aes.Create();
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;

        for (int off = 0; off <= dll.Length - 16; off++)
        {
            byte[] key = new byte[16];
            Array.Copy(dll, off, key, 0, 16);
            try
            {
                aes.Key = key;
                using (var dec = aes.CreateDecryptor())
                    dec.TransformBlock(fw, 0, sample, buf, 0);
            }
            catch { continue; }
            double e = Entropy(buf, sample);
            if (e < 7.2)
            {
                Console.WriteLine("off=0x{0:x} entropy={1:F3}", off, e);
                hits++;
                if (hits > 40) break;
            }
        }
        Console.WriteLine("done hits=" + hits);
    }
}
