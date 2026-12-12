namespace Silkroad.Smc.Plugins.SrUserEdit
{
    /// <summary>
    /// The answer to an 0x4007 edit (opcode 0x8007). The retail handler of this answer was never recovered in a
    /// form that shows a field, so the body is kept verbatim and nothing is read from it; no field is confirmed
    /// against a server.
    /// </summary>
    public sealed class EditResult
    {
        internal EditResult(byte[] body)
        {
            Body = body;
        }

        /// <summary>The whole answer body, raw.</summary>
        public byte[] Body { get; }
    }
}
