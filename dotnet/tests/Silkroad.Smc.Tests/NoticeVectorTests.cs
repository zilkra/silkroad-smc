using System.Collections.Generic;
using Silkroad.Net;
using Silkroad.Smc.Plugins.Notice;
using Xunit;

namespace Silkroad.Smc.Tests
{
    /// <summary>Runs vectors/&lt;game build&gt;/notice.txt.</summary>
    public class NoticeVectorTests
    {
        private const string File = "notice.txt";

        public static IEnumerable<object[]> Cases() => VectorFile.Names(File);

        [Fact]
        public void TheFileHoldsAllItsCases()
        {
            Assert.True(VectorFile.Load(File).Count >= 49);
        }

        [Theory]
        [MemberData(nameof(Cases))]
        public void Case(string name)
        {
            VectorCase c = VectorFile.Find(File, name);
            switch (c.Raw("kind"))
            {
                case "request":
                    switch (c.Raw("message"))
                    {
                        case "add":
                            VectorChecks.AssertBuilt(c, NoticeCodec.BuildAddNotice((byte)c.Num("content_id_u8"), c.Str("subject"), c.Str("text")));
                            break;
                        case "edit":
                            VectorChecks.AssertBuilt(c, NoticeCodec.BuildEditNotice(c.Num("id_u32"), c.Str("subject"), c.Str("text")));
                            break;
                        case "delete":
                            VectorChecks.AssertBuilt(c, NoticeCodec.BuildDeleteNotice(c.Num("id_u32")));
                            break;
                        case "list":
                            VectorChecks.AssertBuilt(c, NoticeCodec.BuildListNotices((byte)c.Num("content_id_u8")));
                            break;
                        default:
                            throw new Xunit.Sdk.XunitException("unknown message " + c.Raw("message"));
                    }
                    break;

                case "list_result":
                    bool listOk = NoticeCodec.TryParseNoticeList(VectorChecks.PacketOf(c), out NoticeListResult? list, out string? listError);
                    if (VectorChecks.AssertDecoded(c, listOk))
                    {
                        Assert.Null(listError);
                        Assert.Equal(c.Num("result_u8"), (uint)list!.Result);
                        Assert.Equal(c.Dec("rows"), list.Articles.Count);
                        for (int i = 0; i < list.Articles.Count; i++)
                        {
                            string r = "r" + i + "_";
                            NoticeArticle article = list.Articles[i];
                            Assert.Equal(c.Num(r + "id_u32"), article.Id);
                            Assert.Equal(c.Num(r + "flag_u8"), (uint)article.Flag);
                            Assert.Equal(c.Bytes(r + "subject"), article.Subject);
                            Assert.Equal(c.Bytes(r + "text"), article.Text);
                            Assert.Equal(c.Bytes(r + "editdate"), article.EditDate);
                        }
                    }
                    else
                    {
                        Assert.NotNull(listError);
                    }
                    break;

                case "write_result":
                    NoticeWriteResult? write;
                    string? writeError;
                    bool writeOk;
                    switch (c.Raw("message"))
                    {
                        case "add":
                            writeOk = NoticeCodec.TryParseAddNoticeResult(VectorChecks.PacketOf(c), out write, out writeError);
                            break;
                        case "edit":
                            writeOk = NoticeCodec.TryParseEditNoticeResult(VectorChecks.PacketOf(c), out write, out writeError);
                            break;
                        case "delete":
                            writeOk = NoticeCodec.TryParseDeleteNoticeResult(VectorChecks.PacketOf(c), out write, out writeError);
                            break;
                        default:
                            throw new Xunit.Sdk.XunitException("unknown message " + c.Raw("message"));
                    }
                    if (VectorChecks.AssertDecoded(c, writeOk))
                    {
                        Assert.Null(writeError);
                        Assert.Equal(c.Flag("has_result"), write!.HasResult);
                        Assert.Equal(c.Num("result_u8"), (uint)write.Result);
                        Assert.Equal(c.Num("result_u8") == 1 && c.Flag("has_result"), write.Ok);
                    }
                    else
                    {
                        Assert.NotNull(writeError);
                    }
                    break;

                case "constant":
                    Assert.Equal(c.Num("value_u32"), Constant(c.Raw("name")));
                    break;

                default:
                    throw new Xunit.Sdk.XunitException("unknown kind " + c.Raw("kind"));
            }
        }

        private static uint Constant(string name)
        {
            switch (name)
            {
                case "notice_list": return NoticeCodec.OpNoticeList;
                case "add_result": return NoticeCodec.OpAddResult;
                case "delete_answer": return NoticeCodec.OpDeleteAnswer;
                case "edit_answer": return NoticeCodec.OpEditAnswer;
                default: throw new Xunit.Sdk.XunitException("unknown constant " + name);
            }
        }
    }
}
