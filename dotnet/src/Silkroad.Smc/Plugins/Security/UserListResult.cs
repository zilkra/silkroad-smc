using System.Collections.Generic;

namespace Silkroad.Smc.Plugins.Security
{
    /// <summary>
    /// The 0xB400 user page: a result byte, an error code when the result is 2, and the 518-byte user records.
    /// </summary>
    public sealed class UserListResult
    {
        internal UserListResult(byte result, byte errorCode, IReadOnlyList<UserRecord> records)
        {
            Result = result;
            ErrorCode = errorCode;
            Records = records;
        }

        /// <summary>The result byte; 2 is "query user fail" and any other value is a normal page.</summary>
        public byte Result { get; }

        /// <summary>The failure code, meaningful only when the result is 2.</summary>
        public byte ErrorCode { get; }

        /// <summary>The user records, in wire order.</summary>
        public IReadOnlyList<UserRecord> Records { get; }

        /// <summary>True when the result byte is the failure value 2.</summary>
        public bool IsRefused => Result == 2;
    }
}
