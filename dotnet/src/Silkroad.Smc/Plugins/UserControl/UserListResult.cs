using System.Collections.Generic;

namespace Silkroad.Smc.Plugins.UserControl
{
    /// <summary>The decoded 0xB200 answer to a user query.</summary>
    public sealed class UserListResult
    {
        internal UserListResult(byte result, byte extra, IReadOnlyList<UserRow> rows)
        {
            Result = result;
            Extra = extra;
            Rows = rows;
        }

        /// <summary>The first body byte. 1 means a page of rows follows.</summary>
        public byte Result { get; }

        /// <summary>The byte after a result other than 1 (not decoded); 0 for a page.</summary>
        public byte Extra { get; }

        /// <summary>The rows of the page; empty when <see cref="IsPage"/> is false.</summary>
        public IReadOnlyList<UserRow> Rows { get; }

        /// <summary>True when the answer holds a page of rows.</summary>
        public bool IsPage => Result == UserControlCodec.PageFollows;
    }
}
