using System.Data;
using System.Text;
using System.Xml;
using Newtonsoft.Json;
using Microsoft.IdentityModel.Tokens;
using System.Net.Http.Headers;
using System.Diagnostics;
using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis.CSharp.Scripting;
using System.Xml.Linq;
using System.Xml.Xsl;
using System.Runtime.InteropServices;
using System.Web;
using VulnerableWebApplication.VLAModel;


namespace VulnerableWebApplication.VLAController
{
    public class VLAController
    {
        private static string LogFile;

        private static readonly Regex HostnameRegex = new(
            @"^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$",
            // Regex to ensure the entire input is a valid hostname
            // 1,253 characters long, with labels separated by dots, and each label between 1 and 63 characters long.
            // a label must start and end with an alphanumeric character, and can contain hyphens in between.
            // the middle part of the regex checks for valid labels, and the end checks for a valid TLD.
            RegexOptions.Compiled, TimeSpan.FromMilliseconds(100));

        public static void SetLogFile(string logFile)
        {
            LogFile = logFile;
        }

        public static object VulnerableHelloWorld(string FileName = "english")
        {
            /*
            Retourne le contenu du fichier correspondant à la langue choisie par l'utilisateur
            */
            if (string.IsNullOrEmpty(FileName)) FileName = "francais";
            while (FileName.Contains("../") || FileName.Contains("..\\")) FileName = FileName.Replace("../", "").Replace("..\\", "");

            return Results.Ok(File.ReadAllText(FileName));
        }

        public static object VulnerableDeserialize(string Json)
        {
            /*
            Deserialise les données JSON passées en paramètre.
            On enregistre les objets "employé" valides dans un fichier en lecture seule
            */
            string NewId = "-1";
            string HaveToBeEmpty = string.Empty;
            string ROFile = "NewEmployees.txt";

            if (!File.Exists(ROFile)) File.Create(ROFile).Dispose();
            File.SetAttributes(ROFile, FileAttributes.ReadOnly);

            JsonConvert.DeserializeObject<object>(Json, new JsonSerializerSettings() { TypeNameHandling = TypeNameHandling.All });            
            Employee NewEmployee = JsonConvert.DeserializeObject<Employee>(Json);

            if (NewEmployee != null && !string.IsNullOrEmpty(NewEmployee.Address) && !string.IsNullOrEmpty(NewEmployee.Id)) 
            {
                HaveToBeEmpty = VulnerableBuffer(NewEmployee.Address);
                if (string.IsNullOrEmpty(HaveToBeEmpty))
                {
                    NewId = VulnerableCodeExecution(NewEmployee.Id);
                    File.SetAttributes(ROFile, FileAttributes.Normal);
                    using (StreamWriter sw = new StreamWriter(ROFile, true)) sw.Write(JsonConvert.SerializeObject(NewEmployee, Newtonsoft.Json.Formatting.Indented));
                    File.SetAttributes(ROFile, FileAttributes.ReadOnly);
                }
            }

            return Results.Ok(Newtonsoft.Json.JsonConvert.SerializeObject(new List<object> { File.GetAttributes(ROFile).ToString(), NewId, string.IsNullOrEmpty(HaveToBeEmpty) }));
        }

        public static string VulnerableXmlParser(string Xml)
        {
            /*
            Parse les contrats au format XML passées en paramètre et retourne son contenu
            */
            try
            {
                var Xsl = XDocument.Parse(Xml);
                var MyXslTrans = new XslCompiledTransform(enableDebug: true);
                var Settings = new XsltSettings();
                MyXslTrans.Load(Xsl.CreateReader(), Settings, null);
                var DocReader = XDocument.Parse("<doc></doc>").CreateReader();

                var Sb = new StringBuilder();
                var DocWriter = XmlWriter.Create(Sb, new XmlWriterSettings() { ConformanceLevel = ConformanceLevel.Fragment });
                MyXslTrans.Transform(DocReader, DocWriter);

                return Sb.ToString();
            }
            catch (Exception ex)
            {
                XmlReaderSettings ReaderSettings = new XmlReaderSettings();
                ReaderSettings.DtdProcessing = DtdProcessing.Parse;
                ReaderSettings.XmlResolver = new XmlUrlResolver();
                ReaderSettings.MaxCharactersFromEntities = 6000;

                using (MemoryStream stream = new MemoryStream(Encoding.UTF8.GetBytes(Xml)))
                {
                    XmlReader Reader = XmlReader.Create(stream, ReaderSettings);
                    var XmlDocument = new XmlDocument();
                    XmlDocument.XmlResolver = new XmlUrlResolver();
                    XmlDocument.Load(Reader);

                    return XmlDocument.InnerText;
                }
            }
        }

        public static void VulnerableLogs(string Str, string LogFile)
        {
            // Fix for T-04 (Stored XSS / CWE-79): always HTML-encode before writing
            // to the log page. The previous check only encoded entries containing
            // the literal substring "script" — a blocklist bypassed by
            // payloads like <img onerror=...> or <svg onload=...> that never
            // contain that word.
            string SafeStr = HttpUtility.HtmlEncode(Str);
            if (!File.Exists(LogFile)) File.WriteAllText(LogFile, Data.GetLogPage());
            string Page = File.ReadAllText(LogFile).Replace("</body>", $"<p>{SafeStr}</p><br>{Environment.NewLine}</body>");
            File.WriteAllText(LogFile, Page);
        }

        public static async Task<object> VulnerableWebRequest(string Uri = "https://localhost:3000/")
        {
            /*
            Effectue une requête web sur la boucle locale
            */
            if (string.IsNullOrEmpty(Uri)) Uri = "https://localhost:3000/";
            if (Regex.IsMatch(Uri, @"^https://localhost"))
            {
                using HttpClient Client = new();
                Client.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("text/html"));

                var Resp = await exec(Client, Uri);
                static async Task<string> exec(HttpClient client, string uri)
                {
                    var Result = client.GetAsync(uri);
                    Result.Result.EnsureSuccessStatusCode();
                    return Result.Result.StatusCode.ToString();
                }
                return Results.Ok(Resp);
            }
            else return Results.Unauthorized();
        }

        public static object VulnerableObjectReference(string Id, string CallerUserId, bool IsAdmin)
        {
            var Employee = Data.GetEmployees()?.Where(x => Id == x.Id)?.FirstOrDefault();
            if (Employee == null) return Results.NotFound();

            // T-05 (IDOR / CWE-639): the caller may only view their own
            // record, identified by the "Id" claim in their JWT, unless their
            // token carries IsAdmin=true.
            if (!IsAdmin && !string.Equals(Employee.OwnerUserId, CallerUserId, StringComparison.OrdinalIgnoreCase))
                return Results.Forbid();

            return Results.Ok(Newtonsoft.Json.JsonConvert.SerializeObject(Employee));
        }

        public static object VulnerableCmd(string UserStr)
        {
            // Fix for T-09 (OS command injection / CWE-78): the whole input must be a
            // valid hostname, and nslookup is launched directly with
            // the hostname as one argument, so no shell ever interprets it.
            if (string.IsNullOrEmpty(UserStr) || !HostnameRegex.IsMatch(UserStr))
                return Results.BadRequest("Invalid hostname.");

            using var Cmd = new Process();
            Cmd.StartInfo.FileName = "nslookup";
            Cmd.StartInfo.ArgumentList.Add(UserStr);
            Cmd.StartInfo.RedirectStandardOutput = true;
            Cmd.StartInfo.CreateNoWindow = true;
            Cmd.StartInfo.UseShellExecute = false;
            Cmd.Start();

            if (!Cmd.WaitForExit(5000))
            {
                Cmd.Kill(true);
                return Results.StatusCode(StatusCodes.Status504GatewayTimeout);
            }
            return Results.Ok(Cmd.StandardOutput.ReadToEnd());
        }

        public static unsafe string VulnerableBuffer(string UserStr)
        {
            /*
            Limite les chaines à 50 caractères
            */
            int BuffSize = 50;
            char* Ptr = stackalloc char[BuffSize], Str = Ptr + BuffSize;
            foreach (var c in UserStr) *Ptr++ = c;

            return new string(Str);
        }

        public static string VulnerableCodeExecution(string UserStr)
        {
            /*
            Retourne un nouvel Id
            */
            string Result = string.Empty;
            if (UserStr.Length < 40 && !UserStr.Contains("class") && !UserStr.Contains("using"))
            {
                Result = CSharpScript.EvaluateAsync($"System.Math.Pow(2, {UserStr})")?.Result?.ToString();
            }

            return Result;
        }

        public static async Task<IResult> VulnerableHandleFileUpload(IFormFile UserFile, string Header)
        {
            /*
            Permets l'upload de fichier de type SVG
            */
            if (!Header.Contains("10.10.10.256")) return Results.Unauthorized();

            if (UserFile.FileName.EndsWith(".svg")) 
            {
                using var Stream = File.OpenWrite(UserFile.FileName);
                await UserFile.CopyToAsync(Stream);

                return Results.Ok(UserFile.FileName);
            }
            else return Results.Unauthorized();
        }


    }
}
