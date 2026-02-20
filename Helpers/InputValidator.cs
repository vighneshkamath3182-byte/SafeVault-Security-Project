using System.Text.RegularExpressions;
using System.Web;

namespace SafeVault_Security_Project.Helpers
{
    // Copilot assisted in generating these validation and
    // sanitization methods to prevent SQL injection and XSS
    public static class InputValidator
    {
        // Prevents SQL injection by detecting dangerous patterns
        public static bool ContainsSqlInjection(string input)
        {
            if (string.IsNullOrWhiteSpace(input)) return false;

            var sqlPatterns = new[]
            {
                @"(\bSELECT\b|\bINSERT\b|\bUPDATE\b|\bDELETE\b|\bDROP\b|\bEXEC\b)",
                @"(--|;|\/\*|\*\/|xp_)",
                @"(\bOR\b\s+\d+\s*=\s*\d+|\bAND\b\s+\d+\s*=\s*\d+)",
                @"'\s*(OR|AND)\s*'",
                @"UNION\s+SELECT"
            };

            return sqlPatterns.Any(pattern =>
                Regex.IsMatch(input, pattern,
                    RegexOptions.IgnoreCase));
        }

        // Prevents XSS by sanitizing HTML characters
        public static string SanitizeInput(string input)
        {
            if (string.IsNullOrWhiteSpace(input))
                return string.Empty;

            // Encode HTML special characters to prevent XSS
            input = HttpUtility.HtmlEncode(input);

            // Remove any remaining script-related content
            input = Regex.Replace(input,
                @"<script[^>]*>.*?</script>",
                string.Empty,
                RegexOptions.IgnoreCase | RegexOptions.Singleline);

            return input.Trim();
        }

        // Validates email format
        public static bool IsValidEmail(string email)
        {
            if (string.IsNullOrWhiteSpace(email)) return false;
            return Regex.IsMatch(email,
                @"^[^@\s]+@[^@\s]+\.[^@\s]+$",
                RegexOptions.IgnoreCase);
        }

        // Validates password strength
        public static bool IsStrongPassword(string password)
        {
            if (string.IsNullOrWhiteSpace(password)) return false;
            return Regex.IsMatch(password,
                @"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$");
        }
    }
}