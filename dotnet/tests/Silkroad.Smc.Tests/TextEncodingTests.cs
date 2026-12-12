using System;
using System.Text;
using Silkroad.Net;
using Silkroad.Smc.Plugins.Cas;
using Silkroad.Smc.Plugins.ModulePatch;
using Silkroad.Smc.Plugins.Notice;
using Silkroad.Smc.Plugins.Security;
using Silkroad.Smc.Plugins.ServerControl;
using Silkroad.Smc.Plugins.SrNotice;
using Silkroad.Smc.Plugins.SrScheduler;
using Silkroad.Smc.Plugins.SrUserEdit;
using Silkroad.Smc.Plugins.UserControl;
using Xunit;

namespace Silkroad.Smc.Tests
{
    /// <summary>Text arguments: ASCII needs nothing, anything else needs an encoding, and nothing is replaced silently.</summary>
    public class TextEncodingTests
    {
        private const string Turkish = "\u015eehir";

        static TextEncodingTests() => Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);

        [Fact]
        public void TextOutsideAsciiNeedsAnEncoding()
        {
            Assert.Equal("text", Assert.Throws<ArgumentException>(() => SrNoticeCodec.BuildSendNotice(Turkish)).ParamName);
            Assert.Equal("subject", Assert.Throws<ArgumentException>(() => NoticeCodec.BuildAddNotice(0, Turkish, "text")).ParamName);
            Assert.Throws<ArgumentException>(() => UserControlCodec.BuildBan(Turkish));
            Assert.Equal("userName", Assert.Throws<ArgumentException>(() => SrUserEditCodec.BuildAccountLookup(Turkish)).ParamName);
            Assert.Equal("beginTime", Assert.Throws<ArgumentException>(() => SrSchedulerCodec.BuildScheduleLog(Turkish, "2026-01-01")).ParamName);
            Assert.Equal("query", Assert.Throws<ArgumentException>(() => SecurityCodec.BuildQueryUsers(Turkish)).ParamName);
            Assert.Equal("name", Assert.Throws<ArgumentException>(() => ServerControlCodec.BuildShardNameChange(3, Turkish)).ParamName);
            Assert.Equal("name", Assert.Throws<ArgumentException>(() => CasCodec.BuildCharLookup(Turkish)).ParamName);
            Assert.Equal("description", Assert.Throws<ArgumentException>(() =>
                ModulePatchCodec.BuildPatchUpload(new byte[332], Turkish, Array.Empty<PatchUploadFile>())).ParamName);
        }

        [Fact]
        public void TheEncodingDecidesTheBytes()
        {
            Packet packet = SrNoticeCodec.BuildSendNotice(Turkish, Encoding.GetEncoding(1254));
            Assert.Equal(new byte[] { 5, 0, 0xde, 0x65, 0x68, 0x69, 0x72 }, packet.Body);
            Assert.Equal(new byte[] { 6, 0, 0xc5, 0x9e, 0x65, 0x68, 0x69, 0x72 }, SrNoticeCodec.BuildSendNotice(Turkish, Encoding.UTF8).Body);
            Assert.Equal(new byte[] { 3, 0, 0, 5, 0, 0xde, 0x65, 0x68, 0x69, 0x72 },
                ServerControlCodec.BuildShardNameChange(3, Turkish, Encoding.GetEncoding(1254)).Body);
            Assert.Equal(new byte[] { 5, 0, 0xde, 0x65, 0x68, 0x69, 0x72 },
                CasCodec.BuildCharLookup(Turkish, Encoding.GetEncoding(1254)).Body);
            byte[] upload = ModulePatchCodec.BuildPatchUpload(
                new byte[332], Turkish, Array.Empty<PatchUploadFile>(), Encoding.GetEncoding(1254)).Body;
            Assert.Equal(new byte[] { 0xde, 0x65, 0x68, 0x69, 0x72 }, upload[0x0b..0x10]);
        }

        [Fact]
        public void CredentialsFollowTheSameRule()
        {
            Assert.Throws<ArgumentException>(() => SessionCodec.BuildLoginRequest("operator", Turkish));
            Packet packet = SessionCodec.BuildLoginRequest("operator", Turkish, Encoding.GetEncoding(1254));
            string hash = Md5.Hex(new byte[] { 0xde, 0x65, 0x68, 0x69, 0x72 });
            Assert.Contains(hash, Encoding.ASCII.GetString(packet.Body));
        }

        [Fact]
        public void ACharacterTheEncodingDoesNotHaveIsAnError()
        {
            Assert.Throws<EncoderFallbackException>(() => SrNoticeCodec.BuildSendNotice(Turkish, Encoding.GetEncoding(1256)));
        }
    }
}
