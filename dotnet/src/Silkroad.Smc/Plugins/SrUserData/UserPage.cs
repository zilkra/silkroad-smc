using System;

namespace Silkroad.Smc.Plugins.SrUserData
{
    /// <summary>
    /// The user/character fields of a page-1 0x8002 answer, in the console's read order. The fields with a name were matched
    /// to a character row of a retail server; the ones named by a letter were zero or empty there and are not known.
    /// </summary>
    public sealed class UserPage
    {
        internal UserPage()
        {
            RefCode = Array.Empty<byte>();
            B = Array.Empty<byte>();
            RegionName = Array.Empty<byte>();
            LastLogout = Array.Empty<byte>();
            W = Array.Empty<byte>();
            X = Array.Empty<byte>();
        }

        internal UserPage(byte a, byte[] refCode, byte[] b, byte level, byte maxLevel, ulong exp, uint skillExp,
            ushort strength, ushort intellect, ulong gold, uint skillPoints, ushort j, byte hwanCount, uint hp,
            uint mp, byte[] regionName, ushort region, float posX, float posY, float posZ, byte s, ushort t,
            uint u, byte[] lastLogout, byte[] w, byte[] x, byte y, byte z, uint aa, uint ab, uint ac)
        {
            A = a;
            RefCode = refCode;
            B = b;
            Level = level;
            MaxLevel = maxLevel;
            Exp = exp;
            SkillExp = skillExp;
            Strength = strength;
            Intellect = intellect;
            Gold = gold;
            SkillPoints = skillPoints;
            J = j;
            HwanCount = hwanCount;
            Hp = hp;
            Mp = mp;
            RegionName = regionName;
            Region = region;
            PosX = posX;
            PosY = posY;
            PosZ = posZ;
            S = s;
            T = t;
            U = u;
            LastLogout = lastLogout;
            W = w;
            X = x;
            Y = y;
            Z = z;
            Aa = aa;
            Ab = ab;
            Ac = ac;
        }

        /// <summary>Field a, not matched to a column.</summary>
        public byte A { get; }

        /// <summary>The code name of the character model, for example CHAR_EU_MAN_PRIEST, raw bytes. It is not the character name.</summary>
        public byte[] RefCode { get; }

        /// <summary>Field b, raw bytes, not matched to a column.</summary>
        public byte[] B { get; }

        /// <summary>The current level.</summary>
        public byte Level { get; }

        /// <summary>The highest level reached.</summary>
        public byte MaxLevel { get; }

        /// <summary>The experience inside the current level.</summary>
        public ulong Exp { get; }

        /// <summary>The skill experience.</summary>
        public uint SkillExp { get; }

        /// <summary>The strength.</summary>
        public ushort Strength { get; }

        /// <summary>The intellect.</summary>
        public ushort Intellect { get; }

        /// <summary>The gold the character carries.</summary>
        public ulong Gold { get; }

        /// <summary>The unspent skill points.</summary>
        public uint SkillPoints { get; }

        /// <summary>Field j, probably the unspent stat points: it was 0 in the row it was compared with.</summary>
        public ushort J { get; }

        /// <summary>The remaining hwan count.</summary>
        public byte HwanCount { get; }

        /// <summary>The hit points.</summary>
        public uint Hp { get; }

        /// <summary>The mana points.</summary>
        public uint Mp { get; }

        /// <summary>The name of the region the character is in, raw bytes.</summary>
        public byte[] RegionName { get; }

        /// <summary>The region id.</summary>
        public ushort Region { get; }

        /// <summary>The x position in the region.</summary>
        public float PosX { get; }

        /// <summary>The y position (height).</summary>
        public float PosY { get; }

        /// <summary>The z position in the region.</summary>
        public float PosZ { get; }

        /// <summary>Field s, not matched to a column.</summary>
        public byte S { get; }

        /// <summary>Field t, not matched to a column.</summary>
        public ushort T { get; }

        /// <summary>Field u, not matched to a column.</summary>
        public uint U { get; }

        /// <summary>The time of the last logout as text, raw bytes.</summary>
        public byte[] LastLogout { get; }

        /// <summary>Field w, raw bytes, not matched to a column.</summary>
        public byte[] W { get; }

        /// <summary>Field x, raw bytes, not matched to a column.</summary>
        public byte[] X { get; }

        /// <summary>Field y, not matched to a column.</summary>
        public byte Y { get; }

        /// <summary>Field z, not matched to a column.</summary>
        public byte Z { get; }

        /// <summary>Field aa, not matched to a column.</summary>
        public uint Aa { get; }

        /// <summary>Field ab, not matched to a column.</summary>
        public uint Ab { get; }

        /// <summary>Field ac, not matched to a column.</summary>
        public uint Ac { get; }
    }
}
