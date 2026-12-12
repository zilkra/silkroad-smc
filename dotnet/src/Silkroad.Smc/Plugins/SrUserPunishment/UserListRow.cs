namespace Silkroad.Smc.Plugins.SrUserPunishment
{
    /// <summary>One row of a 0xB406 user-list page.</summary>
    public sealed class UserListRow
    {
        internal UserListRow(byte[] userId, byte blockState, byte[] raw)
        {
            UserId = userId;
            BlockState = blockState;
            Raw = raw;
        }

        /// <summary>The user id, raw bytes: record +4, a NUL-terminated buffer, not a length-prefixed string.</summary>
        public byte[] UserId { get; }

        /// <summary>Record +0x84: 0 normal, anything else blocked or expired.</summary>
        public byte BlockState { get; }

        /// <summary>The whole 0xA5 record, verbatim.</summary>
        public byte[] Raw { get; }
    }
}
