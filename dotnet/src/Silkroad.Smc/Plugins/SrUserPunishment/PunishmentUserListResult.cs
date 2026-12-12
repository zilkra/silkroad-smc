using System.Collections.Generic;

namespace Silkroad.Smc.Plugins.SrUserPunishment
{
    /// <summary>The decoded 0xB406 user-list page.</summary>
    public sealed class PunishmentUserListResult
    {
        internal PunishmentUserListResult(byte status, IReadOnlyList<UserListRow> rows)
        {
            Status = status;
            Rows = rows;
        }

        /// <summary>The first body byte. Only 1 is followed by rows.</summary>
        public byte Status { get; }

        /// <summary>The rows of the page; empty when <see cref="Page"/> is false.</summary>
        public IReadOnlyList<UserListRow> Rows { get; }

        /// <summary>True when the status is 1, the only value with a page.</summary>
        public bool Page => Status == SrUserPunishmentCodec.UserListPageCheck;
    }
}
