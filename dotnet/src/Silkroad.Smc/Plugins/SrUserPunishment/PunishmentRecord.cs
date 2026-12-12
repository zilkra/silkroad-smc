namespace Silkroad.Smc.Plugins.SrUserPunishment
{
    /// <summary>
    /// One 0x84C punishment record of a 0xB407 list. The record is the <c>_Punishment</c> row packed in column
    /// order; the fields the export does not settle stay raw.
    /// </summary>
    public sealed class PunishmentRecord
    {
        internal PunishmentRecord(
            byte status,
            byte[] raw,
            uint serialNo,
            uint userJid,
            byte blockType,
            byte[] executor,
            ushort shardId,
            byte[] charName,
            byte[] charInfo,
            byte[] posInfo,
            byte[] guide,
            byte[] description,
            byte[][] dates)
        {
            Status = status;
            Raw = raw;
            SerialNo = serialNo;
            UserJid = userJid;
            BlockType = blockType;
            Executor = executor;
            ShardId = shardId;
            CharName = charName;
            CharInfo = charInfo;
            PosInfo = posInfo;
            Guide = guide;
            Description = description;
            Dates = dates;
        }

        /// <summary>Record byte +0x84B: 0 executing, 1 deleted for update, 2 updated, 4 expired, anything else invalid.</summary>
        public byte Status { get; }

        /// <summary>The whole 0x84C record, verbatim.</summary>
        public byte[] Raw { get; }

        /// <summary>The serial number (record +0).</summary>
        public uint SerialNo { get; }

        /// <summary>The user jid (record +4).</summary>
        public uint UserJid { get; }

        /// <summary>The block type (record +8).</summary>
        public byte BlockType { get; }

        /// <summary>The executor, raw bytes (record +9, a 128-byte NUL-terminated buffer).</summary>
        public byte[] Executor { get; }

        /// <summary>The shard id (record +0x89).</summary>
        public ushort ShardId { get; }

        /// <summary>The character name, raw bytes (record +0x8B, 64 bytes).</summary>
        public byte[] CharName { get; }

        /// <summary>The character info, raw bytes (record +0xCB, 256 bytes).</summary>
        public byte[] CharInfo { get; }

        /// <summary>The position info, raw bytes (record +0x1CB, 64 bytes).</summary>
        public byte[] PosInfo { get; }

        /// <summary>The guide, raw bytes (record +0x20B, 512 bytes).</summary>
        public byte[] Guide { get; }

        /// <summary>The description, raw bytes (record +0x40B, 1024 bytes).</summary>
        public byte[] Description { get; }

        /// <summary>The four 16-byte timestamps at +0x80B, +0x81B, +0x82B and +0x83B.</summary>
        public byte[][] Dates { get; }
    }
}
