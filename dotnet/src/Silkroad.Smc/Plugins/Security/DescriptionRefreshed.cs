namespace Silkroad.Smc.Plugins.Security
{
    /// <summary>
    /// The 0x3306 "security description data refreshed" push. Its handler reads nothing, so every body is acceptable
    /// and only its size is reported. The shape of the body is not confirmed against a server.
    /// </summary>
    public sealed class DescriptionRefreshed
    {
        internal DescriptionRefreshed(int bodySize)
        {
            BodySize = bodySize;
        }

        /// <summary>The size of the whole body.</summary>
        public int BodySize { get; }
    }
}
