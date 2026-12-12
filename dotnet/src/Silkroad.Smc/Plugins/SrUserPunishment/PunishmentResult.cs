namespace Silkroad.Smc.Plugins.SrUserPunishment
{
    /// <summary>The decoded 0xB408 register/update result.</summary>
    public sealed class PunishmentResult
    {
        internal PunishmentResult(byte a, byte b, byte reason, bool hasReason)
        {
            A = a;
            B = b;
            Reason = reason;
            HasReason = hasReason;
        }

        /// <summary>The first result byte; 1 means the job finished.</summary>
        public byte A { get; }

        /// <summary>The second result byte; 0 registered, 1 updated.</summary>
        public byte B { get; }

        /// <summary>The failure reason byte; only read when <see cref="A"/> is not 1. CAPTURE_GATED: the byte is kept verbatim.</summary>
        public byte Reason { get; }

        /// <summary>True when a failure reason byte was present.</summary>
        public bool HasReason { get; }

        /// <summary>True when the answer reports a registered punishment.</summary>
        public bool Registered => A == SrUserPunishmentCodec.PunishmentJobDone && B == SrUserPunishmentCodec.PunishmentJobRegister;

        /// <summary>True when the answer reports an updated punishment.</summary>
        public bool Updated => A == SrUserPunishmentCodec.PunishmentJobDone && B == SrUserPunishmentCodec.PunishmentJobUpdate;

        /// <summary>True when the answer reports a failure.</summary>
        public bool Failed => A != SrUserPunishmentCodec.PunishmentJobDone;
    }
}
