using SafeVault.Helpers;
using Xunit;

namespace SafeVault.Tests
{
    public class SafeVaultTests
    {
        // ── Input Validation Tests ──────────────────────────

        [Fact]
        public void SqlInjection_DetectsSelectStatement()
        {
            var maliciousInput = "'; SELECT * FROM Users; --";
            var result = InputValidator
                .ContainsSqlInjection(maliciousInput);
            Assert.True(result);
        }

        [Fact]
        public void SqlInjection_DetectsDropStatement()
        {
            var maliciousInput = "'; DROP TABLE Users; --";
            var result = InputValidator
                .ContainsSqlInjection(maliciousInput);
            Assert.True(result);
        }

        [Fact]
        public void SqlInjection_AllowsCleanInput()
        {
            var cleanInput = "John Doe";
            var result = InputValidator
                .ContainsSqlInjection(cleanInput);
            Assert.False(result);
        }

        [Fact]
        public void XssPrevention_SanitizesScriptTags()
        {
            var xssInput = "<script>alert('XSS')</script>";
            var result = InputValidator.SanitizeInput(xssInput);
            Assert.DoesNotContain("<script>", result);
        }

        [Fact]
        public void XssPrevention_EncodesHtmlCharacters()
        {
            var htmlInput = "<b>Bold Text</b>";
            var result = InputValidator.SanitizeInput(htmlInput);
            Assert.Contains("&lt;", result);
        }

        // ── Password Validation Tests ───────────────────────

        [Fact]
        public void Password_RejectsWeakPassword()
        {
            var weakPassword = "password";
            var result = InputValidator
                .IsStrongPassword(weakPassword);
            Assert.False(result);
        }

        [Fact]
        public void Password_AcceptsStrongPassword()
        {
            var strongPassword = "SecurePass1!";
            var result = InputValidator
                .IsStrongPassword(strongPassword);
            Assert.True(result);
        }

        // ── Email Validation Tests ──────────────────────────

        [Fact]
        public void Email_RejectsInvalidFormat()
        {
            var invalidEmail = "notanemail";
            var result = InputValidator.IsValidEmail(invalidEmail);
            Assert.False(result);
        }

        [Fact]
        public void Email_AcceptsValidFormat()
        {
            var validEmail = "user@example.com";
            var result = InputValidator.IsValidEmail(validEmail);
            Assert.True(result);
        }

        // ── SQL Injection Pattern Tests ─────────────────────

        [Fact]
        public void SqlInjection_DetectsUnionSelect()
        {
            var input = "1 UNION SELECT username, password FROM users";
            var result = InputValidator.ContainsSqlInjection(input);
            Assert.True(result);
        }

        [Fact]
        public void SqlInjection_DetectsOrCondition()
        {
            var input = "' OR 1=1 --";
            var result = InputValidator.ContainsSqlInjection(input);
            Assert.True(result);
        }
    }
}