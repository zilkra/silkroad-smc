namespace Silkroad.Smc.Plugins.Cas
{
    /// <summary>The decoded 0x3415 item update push (CAS.dll FUN_1000D260).</summary>
    public sealed class ItemUpdate
    {
        internal ItemUpdate(byte code, byte flag, uint casIndex, byte category, byte[] text1, byte[] text2, byte[] row)
        {
            Code = code;
            Flag = flag;
            CasIndex = casIndex;
            Category = category;
            Text1 = text1;
            Text2 = text2;
            Row = row;
        }

        /// <summary>0 new item, 1 category, 2 take charge, 3 drop charge, 4 unable, 5 processed.</summary>
        public byte Code { get; }

        /// <summary>The flag byte; 2 means the update failed.</summary>
        public byte Flag { get; }

        /// <summary>True when the update failed (flag 2).</summary>
        public bool Failed => Flag == 2;

        /// <summary>The CAS item index, codes 1 to 5.</summary>
        public uint CasIndex { get; }

        /// <summary>The category, code 1.</summary>
        public byte Category { get; }

        /// <summary>The first string, codes 2 to 4, raw bytes.</summary>
        public byte[] Text1 { get; }

        /// <summary>The second string, codes 2 to 4, raw bytes.</summary>
        public byte[] Text2 { get; }

        /// <summary>For code 0, the item row (the rest of the body), raw.</summary>
        public byte[] Row { get; }
    }
}
