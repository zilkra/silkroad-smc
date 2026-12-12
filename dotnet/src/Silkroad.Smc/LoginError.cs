namespace Silkroad.Smc
{
    /// <summary>How a console login ended.</summary>
    public enum LoginError
    {
        /// <summary>The GlobalManager accepted the login.</summary>
        None,

        /// <summary>The account or password was refused, or the account may not use the console.</summary>
        BadCredentials,

        /// <summary>The GlobalManager could not reach its database.</summary>
        DbError,

        /// <summary>The GlobalManager refused the console version.</summary>
        Version,

        /// <summary>No answer arrived in time.</summary>
        Timeout,

        /// <summary>The connection failed, or the peer is not a GlobalManager.</summary>
        Transport
    }
}
