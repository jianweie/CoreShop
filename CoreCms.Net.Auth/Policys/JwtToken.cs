/***********************************************************************
 *            Project: CoreCms
 *        ProjectName: 核心内容管理系统                                
 *                Web: https://www.corecms.net                      
 *             Author: 大灰灰                                          
 *              Email: jianweie@163.com                                
 *         CreateTime: 2021/1/31 21:45:10
 *        Description: 暂无
 ***********************************************************************/

using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Linq;
using System.Security.Claims;
using System.Text;
using CoreCms.Net.Configuration;
using NETCore.Encrypt;

namespace CoreCms.Net.Auth.Policys
{
    /// <summary>
    /// JWTToken生成类
    /// </summary>
    public class JwtToken
    {
        internal static string Unwrap(string token)
        {
            // 旧客户端仍会直接发送签名令牌，两个格式都交给同一个签名验证器。
            return token.Contains('.') ? token : EncryptProvider.AESDecrypt(token, AppSettingsConstVars.JwtConfigSecretKey);
        }

        /// <summary>
        /// 获取基于JWT的Token
        /// </summary>
        /// <param name="claims">需要在登陆的时候配置</param>
        /// <param name="permissionRequirement">在startup中定义的参数</param>
        /// <param name="encrypt">是否使用现有加密格式传输访问令牌</param>
        /// <returns></returns>
        public static object BuildJwtToken(Claim[] claims, PermissionRequirement permissionRequirement, bool encrypt = false)
        {
            var now = DateTime.Now;
            // 实例化JwtSecurityToken
            var jwt = new JwtSecurityToken(
                issuer: permissionRequirement.Issuer,
                audience: permissionRequirement.Audience,
                claims: claims.Append(new Claim("sid", Guid.NewGuid().ToString("N"))),
                notBefore: now,
                expires: now.Add(permissionRequirement.Expiration),
                signingCredentials: permissionRequirement.SigningCredentials
            );
            // 生成 Token
            var encodedJwt = new JwtSecurityTokenHandler().WriteToken(jwt);
            if (encrypt)
            {
                encodedJwt = EncryptProvider.AESEncrypt(encodedJwt, AppSettingsConstVars.JwtConfigSecretKey);
            }

            //打包返回前台
            var responseJson = new
            {
                success = true,
                token = encodedJwt,
                expires_in = permissionRequirement.Expiration.TotalSeconds,
                token_type = "Bearer"
            };
            return responseJson;
        }
    }
}
