using Microsoft.AspNetCore.Mvc;
using SafeVault_Security_Project.Helpers;
using SafeVault_Security_Project.Models;
using SafeVault_Security_Project.Services;

namespace SafeVault_Security_Project.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class AuthController : ControllerBase
    {
        private readonly UserService _userService;
        private readonly JwtService _jwtService;
        private readonly ILogger<AuthController> _logger;

        public AuthController(
            UserService userService,
            JwtService jwtService,
            ILogger<AuthController> logger)
        {
            _userService = userService;
            _jwtService = jwtService;
            _logger = logger;
        }

        [HttpPost("register")]
        public async Task<IActionResult> Register(
            [FromBody] RegisterRequest request)
        {
            if (!ModelState.IsValid)
                return BadRequest(ModelState);

            if (InputValidator.ContainsSqlInjection(request.FullName) ||
                InputValidator.ContainsSqlInjection(request.Email))
            {
                _logger.LogWarning(
                    "SQL injection attempt detected during registration");
                return BadRequest(new { message = "Invalid input detected" });
            }

            request.FullName = InputValidator.SanitizeInput(request.FullName);

            var result = await _userService.RegisterAsync(request);

            if (!result.Succeeded)
                return BadRequest(new { errors = result.Errors });

            return Ok(new { message = "Registration successful" });
        }

        [HttpPost("login")]
        public async Task<IActionResult> Login(
            [FromBody] LoginRequest request)
        {
            if (!ModelState.IsValid)
                return BadRequest(ModelState);

            if (InputValidator.ContainsSqlInjection(request.Email))
            {
                _logger.LogWarning(
                    "SQL injection attempt detected during login");
                return BadRequest(new { message = "Invalid input detected" });
            }

            var user = await _userService.AuthenticateAsync(
                request.Email, request.Password);

            if (user == null)
                return Unauthorized(new { message = "Invalid credentials" });

            var token = _jwtService.GenerateToken(user);

            return Ok(new
            {
                token,
                role = user.Role,
                message = "Login successful"
            });
        }
    }
}