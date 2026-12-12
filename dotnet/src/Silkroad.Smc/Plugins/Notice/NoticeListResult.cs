using System.Collections.Generic;

namespace Silkroad.Smc.Plugins.Notice
{
    /// <summary>The decoded 0xB206 notice article list.</summary>
    public sealed class NoticeListResult
    {
        internal NoticeListResult(byte result, IReadOnlyList<NoticeArticle> articles)
        {
            Result = result;
            Articles = articles;
        }

        /// <summary>The first body byte. 2 means the query failed and no rows follow.</summary>
        public byte Result { get; }

        /// <summary>The articles of the list; empty when <see cref="Result"/> is 2.</summary>
        public IReadOnlyList<NoticeArticle> Articles { get; }

        /// <summary>True when the answer reports a failed query.</summary>
        public bool Failed => Result == 2;
    }
}
