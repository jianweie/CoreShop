using System;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using StackExchange.Redis;

namespace CoreCms.Net.Auth.Policys
{
    public sealed class TokenRevocation
    {
        private readonly string _key;
        private readonly DateTime _validUntil;

        private TokenRevocation(string signature, DateTime validUntil)
        {
            // 只记录已验证签名的指纹，同一个签名令牌的两种传输格式共用撤销状态。
            var fingerprint = SHA256.HashData(Base64UrlEncoder.DecodeBytes(signature));
            _key = "auth:revoked-token:" + Convert.ToHexString(fingerprint);
            _validUntil = validUntil;
        }

        private static TokenRevocation FromValidatedToken(SecurityToken token, TimeSpan clockSkew)
        {
            var signature = token switch
            {
                JsonWebToken jwt => jwt.EncodedSignature,
                JwtSecurityToken jwt => jwt.RawSignature,
                _ => null
            };
            return string.IsNullOrEmpty(signature) ? null : new TokenRevocation(signature, token.ValidTo + clockSkew);
        }

        internal static async Task CheckAsync(TokenValidatedContext context)
        {
            var revocation = FromValidatedToken(context.SecurityToken, context.Options.TokenValidationParameters.ClockSkew);
            if (revocation == null)
            {
                context.Fail("访问令牌缺少有效签名。");
                return;
            }

            try
            {
                if (await revocation.ExistsAsync(context.HttpContext))
                {
                    context.Fail(new RevokedTokenException());
                    return;
                }
            }
            catch (RedisException error)
            {
                context.HttpContext.Features.Set(new RevocationStoreUnavailable());
                context.Fail(error);
                return;
            }

            context.HttpContext.Features.Set(revocation);
        }

        internal static async Task<bool> IsActiveAsync(HttpContext context, SecurityToken token, TimeSpan clockSkew)
        {
            var revocation = FromValidatedToken(token, clockSkew);
            return revocation != null && !await revocation.ExistsAsync(context);
        }

        private Task<bool> ExistsAsync(HttpContext context)
        {
            return GetDatabase(context).KeyExistsAsync(_key, CommandFlags.DemandMaster);
        }

        public static async Task<bool> RevokeCurrentAsync(HttpContext context)
        {
            var token = context.Features.Get<TokenRevocation>();
            if (token == null)
            {
                return false;
            }

            var remaining = token._validUntil - DateTime.UtcNow;
            if (remaining <= TimeSpan.Zero)
            {
                return true;
            }

            try
            {
                return await GetDatabase(context).StringSetAsync(token._key, "1", remaining);
            }
            catch (RedisException)
            {
                return false;
            }
        }

        private static IDatabase GetDatabase(HttpContext context)
        {
            return context.RequestServices.GetRequiredService<ConnectionMultiplexer>().GetDatabase();
        }

        internal sealed class RevocationStoreUnavailable { }
        internal sealed class RevokedTokenException : SecurityTokenException { }
    }
}
