namespace Silkroad.Smc
{
    /// <summary>
    /// The game build the GlobalManager belongs to. Most messages are the same in both; a codec that differs takes the target.
    /// </summary>
    public enum SmcTarget
    {
        /// <summary>vSRO 1.188.</summary>
        Vsro,

        /// <summary>
        /// iSRO-R. Reserved: its messages are not implemented yet, so a login returns <see cref="LoginError.UnsupportedTarget"/>.
        /// </summary>
        IsroR
    }
}
