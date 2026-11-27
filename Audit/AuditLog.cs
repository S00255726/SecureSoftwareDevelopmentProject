using System.Text.Json;

namespace VulnerableWebApplication.Audit
{
    public static class AuditLog
    {
        private static readonly object Sync = new();
        private const string Path = "audit.log";

        public static void Write(string action, string? user, bool success, string? ip, string requestId)
        {
            var entry = JsonSerializer.Serialize(new
            {
                ts = DateTime.UtcNow.ToString("O"),
                requestId,
                action,
                user = user is { Length: > 100 } ? user[..100] : user,
                success,
                ip
            });

            lock (Sync)
            {
                File.AppendAllText(Path, entry + Environment.NewLine);
            }
        }
    }
}
