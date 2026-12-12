namespace Silkroad.Smc.Plugins.Security
{
    /// <summary>
    /// The answer to one of the 0xB401, 0xB402 and 0xB403 requests: a result byte, then an error code when the
    /// result is 2.
    /// </summary>
    public sealed class AccountResult
    {
        internal AccountResult(byte result, byte errorCode)
        {
            Result = result;
            ErrorCode = errorCode;
        }

        /// <summary>The result byte; 2 is the failure value.</summary>
        public byte Result { get; }

        /// <summary>The failure code, meaningful only when the result is 2.</summary>
        public byte ErrorCode { get; }

        /// <summary>True when the result byte is the failure value 2.</summary>
        public bool IsFailed => Result == 2;
    }
}
