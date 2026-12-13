namespace Silkroad.Smc.Plugins.SrUserEdit
{
    /// <summary>
    /// The answer to the 0x7411 account lookup (opcode 0xB411), SR_UserEdit.dll FUN_10015460: <c>[u8 result]</c>; result 2
    /// is a failure followed by one code byte (1 "cannot find user", any other "internal error"); otherwise the user JID
    /// and a character list follow. The body after the result is kept raw.
    /// </summary>
    public sealed class AccountResult
    {
        internal AccountResult(byte[] body, byte result, bool failed, byte errorCode, uint jid)
        {
            Body = body;
            Result = result;
            Failed = failed;
            ErrorCode = errorCode;
            Jid = jid;
        }

        /// <summary>The whole answer body, raw.</summary>
        public byte[] Body { get; }

        /// <summary>The result byte.</summary>
        public byte Result { get; }

        /// <summary>True when the server answered "failed" (result 2).</summary>
        public bool Failed { get; }

        /// <summary>The user's JID. 0 when the server answered "failed".</summary>
        public uint Jid { get; }

        /// <summary>The error code; only when <see cref="Failed"/>.</summary>
        public byte ErrorCode { get; }
    }
}
