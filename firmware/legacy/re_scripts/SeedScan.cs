using System;
using System.IO;

class SeedScan
{
    static uint Lfsr(uint v)
    {
        uint w10 = v & 0xffffffff;
        uint w16 = (w10 >> 0xf) & 1;
        uint w15 = (((w10 & 0xffff) >> 0xb) & 1) ^ w16;
        uint w1 = (w10 << 1) & 0xffffffff;
        uint w3 = w1 & 0xffffe000;
        uint w4 = w1 & 0x40;
        w1 = (w1 & ~1u) | ((w10 >> 0xf) & 1);
        w3 = (w3 & ~(1u << 0xc)) | ((w15 & 1) << 0xc);
        uint w15b = w10 & 0xff;
        uint w10b = (w15b >> 7) & 1;
        w15 = ((w15b >> 4) & 1) ^ w16;
        w3 = (w3 & ~(1u << 0xb)) | (((w10 >> 0xa) & 1) << 0xb);
        w4 = (w4 & ~3u) | (w1 & 3u);
        w3 = (w3 & ~(1u << 0xa)) | (((w10 >> 9) & 1) << 0xa);
        w4 = (w4 & ~(1u << 4)) | (((w10 >> 3) & 1) << 4);
        w3 = (w3 & ~(1u << 9)) | (((w10 >> 8) & 1) << 9);
        w4 = (w4 & ~(1u << 3)) | (((w10 >> 2) & 1) << 3);
        w3 = (w3 & ~(1u << 8)) | ((w10b & 1) << 8);
        w4 = (w4 & ~(1u << 2)) | (((w10 >> 1) & 1) << 2);
        w3 = (w3 & ~(1u << 7)) | (((w10 >> 6) & 1) << 7);
        w4 = (w4 & ~(1u << 5)) | ((w15 & 1) << 5);
        return (w4 | w3) & 0xffffffff;
    }

    static readonly ushort[] T = { 0x0,0x1021,0x2042,0x3063,0x4084,0x50a5,0x60c6,0x70e7,
        0x8108,0x9129,0xa14a,0xb16b,0xc18c,0xd1ad,0xe1ce,0xf1ef };

    static ushort Crc16(byte[] d, int off, int len)
    {
        ushort crc = 0;
        for (int i = 0; i < len; i++)
        {
            byte b = d[off + i];
            crc = (ushort)(T[((crc >> 12) ^ (b >> 4)) & 0xf] ^ (crc << 4));
            crc = (ushort)(T[((crc >> 12) ^ (b & 0xf)) & 0xf] ^ (crc << 4));
        }
        return crc;
    }

    static void Main(string[] args)
    {
        byte[] flash = File.ReadAllBytes(args[0]);
        int off = args.Length > 2 ? int.Parse(args[2]) : 0x1000;
        byte[] c = new byte[32];
        Array.Copy(flash, off, c, 0, 32);
        byte[] p = new byte[32];
        long limit = args.Length > 1 ? long.Parse(args[1]) : 0x1000000;
        int hits = 0;
        for (uint seed = 0; seed < limit; seed++)
        {
            uint st = seed;
            for (int i = 0; i < 32; i++)
            {
                p[i] = (byte)(c[i] ^ (byte)(st & 0xff));
                st = Lfsr(st);
            }
            ushort stored = (ushort)(p[0] | (p[1] << 8));
            if (Crc16(p, 2, 30) == stored)
            {
                int pr = 0;
                for (int i = 16; i < 32; i++) if (p[i] >= 32 && p[i] < 127) pr++;
                Console.WriteLine("seed=0x{0:x} crc=0x{1:x4} print={2} name={3}", seed, stored, pr,
                    System.Text.Encoding.ASCII.GetString(p, 16, 16).Replace('\0', '.'));
                if (++hits >= 30) break;
            }
        }
        Console.WriteLine("done hits=" + hits);
    }
}


