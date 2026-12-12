namespace Silkroad.Smc.Plugins.SrUserEdit
{
    /// <summary>
    /// The answer to the 0x7411 account lookup (opcode 0xB411). Its retail handler was never recovered in a form
    /// that shows a field, so the body is kept verbatim; no field is confirmed against a server.
    /// </summary>
    public sealed class AccountResult
    {
        internal AccountResult(byte[] body)
        {
            Body = body;
        }

        /// <summary>The whole answer body, raw.</summary>
        public byte[] Body { get; }
    }
}
