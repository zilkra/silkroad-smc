using System.Collections.Generic;

namespace Silkroad.Smc.Plugins.SrUserPunishment
{
    /// <summary>The decoded 0xB407 punishment list of one user.</summary>
    public sealed class PunishmentListResult
    {
        internal PunishmentListResult(byte result, uint userJid, IReadOnlyList<byte[]> text, IReadOnlyList<PunishmentRecord> records)
        {
            Result = result;
            UserJid = userJid;
            Text = text;
            Records = records;
        }

        /// <summary>The first body byte. Only 1 is parsed further.</summary>
        public byte Result { get; }

        /// <summary>The user jid; only meaningful when <see cref="Parsed"/> is true.</summary>
        public uint UserJid { get; }

        /// <summary>The five user strings of the answer, raw bytes.</summary>
        public IReadOnlyList<byte[]> Text { get; }

        /// <summary>The punishment records of the page.</summary>
        public IReadOnlyList<PunishmentRecord> Records { get; }

        /// <summary>True when the result is 1, the only value whose body is parsed.</summary>
        public bool Parsed => Result == SrUserPunishmentCodec.PunishmentListOk;

        /// <summary>True when the body was parsed and the user jid is not the "cannot find user" value.</summary>
        public bool UserFound => Parsed && UserJid != SrUserPunishmentCodec.PunishmentNoUserJid;
    }
}
