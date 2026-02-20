using Microsoft.AspNetCore.Identity;
using SafeVault_Security_Project.Models;

namespace SafeVault_Security_Project.Services
{
    public class UserService
    {
        private readonly UserManager<User> _userManager;

        public UserService(UserManager<User> userManager)
        {
            _userManager = userManager;
        }

        public async Task<User?> AuthenticateAsync(
            string email, string password)
        {
            // Find user by email — parameterized via Identity
            // (prevents SQL injection automatically)
            var user = await _userManager.FindByEmailAsync(email);

            if (user == null || !user.IsActive) return null;

            // Verify password using secure BCrypt hashing
            var isValid = await _userManager
                .CheckPasswordAsync(user, password);

            return isValid ? user : null;
        }

        public async Task<IdentityResult> RegisterAsync(
            RegisterRequest request)
        {
            var user = new User
            {
                FullName = request.FullName,
                Email = request.Email,
                UserName = request.Email,
                Role = request.Role,
                CreatedAt = DateTime.UtcNow
            };

            // Identity handles password hashing securely
            return await _userManager.CreateAsync(
                user, request.Password);
        }
    }
}