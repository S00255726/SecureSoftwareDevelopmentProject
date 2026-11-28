using System.Data;
using System.Security.Claims;
using System.Text;
using System.IdentityModel.Tokens.Jwt;
using Microsoft.IdentityModel.Tokens;
using System.Security.Cryptography;
using Newtonsoft.Json.Linq;


namespace VulnerableWebApplication.VLAIdentity
{
    public class VLAIdentity
    {
        private static string Secret;

        public static void SetSecret(string secret)
        {
            Secret = secret;
        }

        private static string LogFile;

        public static void SetLogFile(string logFile)
        {
            LogFile = logFile;
        }

        public static async Task<object> VulnerableQuery(string User, string Passwd)
        {
            bool IsAdmin = false;
            VLAController.VLAController.VulnerableLogs("login attempt for user:\n" + User + "\n", LogFile);

            var DataSet = VLAModel.Data.GetDataSet();
            var MatchingUserRow = DataSet.Tables[0].AsEnumerable()
                .FirstOrDefault(row => row.Field<string>("User") == User);

            bool PasswordValid = false;
            if (MatchingUserRow != null)
            {
                byte[] salt = Convert.FromBase64String(MatchingUserRow.Field<string>("Salt"));
                string computedHash = VLAModel.Data.HashPassword(Passwd, salt);
                PasswordValid = CryptographicOperations.FixedTimeEquals(
                    Convert.FromBase64String(computedHash),
                    Convert.FromBase64String(MatchingUserRow.Field<string>("Passwd")));
            }

            if (PasswordValid) IsAdmin = MatchingUserRow.Field<int>("IsAdmin") == 1;

            return PasswordValid
                ? Results.Ok(VulnerableGenerateToken(User, IsAdmin))
                : Results.Unauthorized();
        }

        public static string VulnerableGenerateToken(string User, bool IsAdmin)
        {
            /*
            Retourne un token JWT signé pour l'utilisateur passé en paramètre
            */
            var TokenHandler = new JwtSecurityTokenHandler();
            var Key = Encoding.ASCII.GetBytes(Secret);
            var TokenDescriptor = new SecurityTokenDescriptor
            {
                Subject = new ClaimsIdentity(new[]
                  {
                    new Claim("Id", User),
                    new Claim("IsAdmin", IsAdmin.ToString())
                }),
                Expires = DateTime.UtcNow.AddMinutes(30),
                Issuer = "VulnerableLightApp",
                Audience = "VulnerableLightApp",
                SigningCredentials = new SigningCredentials(new SymmetricSecurityKey(Key), SecurityAlgorithms.HmacSha256Signature)
            };
            var Token = TokenHandler.CreateToken(TokenDescriptor);

            return TokenHandler.WriteToken(Token);
        }

        public static bool VulnerableValidateToken(string Token, string Secret)
        {
            /*
            Vérifie la validité du token JWT passé en paramètre
            */
            var TokenHandler = new JwtSecurityTokenHandler();
            var Key = Encoding.ASCII.GetBytes(Secret);
            bool Result = true;
            Token = Token.Substring("Bearer ".Length);

            try
            {
                var JwtSecurityToken = TokenHandler.ReadJwtToken(Token);
                if (JwtSecurityToken.Header.Alg == "HS256" && JwtSecurityToken.Header.Typ == "JWT")
                {
                    TokenHandler.ValidateToken(Token, new TokenValidationParameters
                    {
                        ValidateIssuerSigningKey = true,
                        IssuerSigningKey = new SymmetricSecurityKey(Key),
                        ValidateIssuer = false,
                        ValidateAudience = false,
                        ValidateLifetime = true,
                    }, out SecurityToken validatedToken);

                    var JwtToken = (JwtSecurityToken)validatedToken;
                }
            }
            catch(Exception e) { Result = false; }

            return Result;
        }

        public static bool VulnerableAdminValidateToken(string Token, string Secret)
        {
            /*
            Vérifie la validité du token ADMIN passé en paramètre
            */
            var TokenHandler = new JwtSecurityTokenHandler();
            var Key = Encoding.ASCII.GetBytes(Secret);
            bool Result = false;
            Token = Token.Substring("Bearer ".Length);

            try
            {
                var JwtSecurityToken = TokenHandler.ReadJwtToken(Token);
                if (JwtSecurityToken.Header.Alg == "HS256" || JwtSecurityToken.Header.Typ == "JWT")
                {
                    TokenHandler.ValidateToken(Token, new TokenValidationParameters
                    {
                        ValidateIssuerSigningKey = true,
                        IssuerSigningKey = new SymmetricSecurityKey(Key),
                        ValidateIssuer = false,
                        ValidateAudience = false,
                        ValidateLifetime = true,
                    }, out SecurityToken validatedToken);

                    var JwtToken = (JwtSecurityToken)validatedToken;
                    var claims = JwtToken.Claims;

                    var isAdminClaim = claims.FirstOrDefault(c => c.Type == "IsAdmin");
                    if (isAdminClaim.Value.Contains("True")) Result = true;
                }
            }
            catch (Exception e) { Result = false; }

            return Result;
        }


    }
}
