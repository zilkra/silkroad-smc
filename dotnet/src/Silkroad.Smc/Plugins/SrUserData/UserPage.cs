using System;

namespace Silkroad.Smc.Plugins.SrUserData
{
    /// <summary>
    /// The user/character fields of a page-1 0x8002 answer, in the console's read order. The names are the
    /// inventory's a..ac; only <see cref="Name"/>, the other text fields and the two 64-bit values carry a known
    /// meaning (CAPTURE_GATED for the rest).
    /// </summary>
    public sealed class UserPage
    {
        internal UserPage()
        {
            Name = Array.Empty<byte>();
            B = Array.Empty<byte>();
            N = Array.Empty<byte>();
            V = Array.Empty<byte>();
            W = Array.Empty<byte>();
            X = Array.Empty<byte>();
        }

        internal UserPage(byte a, byte[] name, byte[] b, byte c, byte d, ulong gold, uint e, ushort f, ushort g,
            ulong h, uint i, ushort j, byte k, uint l, uint m, byte[] n, ushort o, uint p, uint q, uint r, byte s,
            ushort t, uint u, byte[] v, byte[] w, byte[] x, byte y, byte z, uint aa, uint ab, uint ac)
        {
            A = a;
            Name = name;
            B = b;
            C = c;
            D = d;
            Gold = gold;
            E = e;
            F = f;
            G = g;
            H = h;
            I = i;
            J = j;
            K = k;
            L = l;
            M = m;
            N = n;
            O = o;
            P = p;
            Q = q;
            R = r;
            S = s;
            T = t;
            U = u;
            V = v;
            W = w;
            X = x;
            Y = y;
            Z = z;
            Aa = aa;
            Ab = ab;
            Ac = ac;
        }

        /// <summary>Field a.</summary>
        public byte A { get; }

        /// <summary>The character name, raw bytes.</summary>
        public byte[] Name { get; }

        /// <summary>Field b, raw bytes.</summary>
        public byte[] B { get; }

        /// <summary>Field c.</summary>
        public byte C { get; }

        /// <summary>Field d.</summary>
        public byte D { get; }

        /// <summary>The gold amount, printed with %I64d by the console.</summary>
        public ulong Gold { get; }

        /// <summary>Field e.</summary>
        public uint E { get; }

        /// <summary>Field f.</summary>
        public ushort F { get; }

        /// <summary>Field g.</summary>
        public ushort G { get; }

        /// <summary>The second 64-bit value, printed with %I64d by the console.</summary>
        public ulong H { get; }

        /// <summary>Field i.</summary>
        public uint I { get; }

        /// <summary>Field j.</summary>
        public ushort J { get; }

        /// <summary>Field k.</summary>
        public byte K { get; }

        /// <summary>Field l.</summary>
        public uint L { get; }

        /// <summary>Field m.</summary>
        public uint M { get; }

        /// <summary>Field n, raw bytes.</summary>
        public byte[] N { get; }

        /// <summary>Field o.</summary>
        public ushort O { get; }

        /// <summary>Field p.</summary>
        public uint P { get; }

        /// <summary>Field q.</summary>
        public uint Q { get; }

        /// <summary>Field r.</summary>
        public uint R { get; }

        /// <summary>Field s.</summary>
        public byte S { get; }

        /// <summary>Field t.</summary>
        public ushort T { get; }

        /// <summary>Field u.</summary>
        public uint U { get; }

        /// <summary>Field v, raw bytes.</summary>
        public byte[] V { get; }

        /// <summary>Field w, raw bytes.</summary>
        public byte[] W { get; }

        /// <summary>Field x, raw bytes.</summary>
        public byte[] X { get; }

        /// <summary>Field y.</summary>
        public byte Y { get; }

        /// <summary>Field z.</summary>
        public byte Z { get; }

        /// <summary>Field aa.</summary>
        public uint Aa { get; }

        /// <summary>Field ab.</summary>
        public uint Ab { get; }

        /// <summary>Field ac.</summary>
        public uint Ac { get; }
    }
}
