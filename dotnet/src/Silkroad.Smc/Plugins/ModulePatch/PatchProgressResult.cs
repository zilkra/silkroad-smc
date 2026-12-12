namespace Silkroad.Smc.Plugins.ModulePatch
{
    /// <summary>The decoded 0x3101 relay and database progress push.</summary>
    public sealed class PatchProgressResult
    {
        internal PatchProgressResult(byte flags, byte relayPhase, ushort relayDone, ushort relayTotal, byte dbPhase, byte dbPercent)
        {
            Flags = flags;
            RelayPhase = relayPhase;
            RelayDone = relayDone;
            RelayTotal = relayTotal;
            DbPhase = dbPhase;
            DbPercent = dbPercent;
        }

        /// <summary>The flags byte; only bits 0 and 1 carry a payload.</summary>
        public byte Flags { get; }

        /// <summary>The relay phase (bit 0); 1 starts relaying the patch data to the download server.</summary>
        public byte RelayPhase { get; }

        /// <summary>The first u16 of the relay status; read for relay phase 2.</summary>
        public ushort RelayDone { get; }

        /// <summary>The second u16 of the relay status; read for relay phase 2.</summary>
        public ushort RelayTotal { get; }

        /// <summary>The database phase (bit 1); 1 starts recording the patch data to the database.</summary>
        public byte DbPhase { get; }

        /// <summary>The database percentage; read for database phase 2.</summary>
        public byte DbPercent { get; }
    }
}
