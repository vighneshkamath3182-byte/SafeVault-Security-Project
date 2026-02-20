using System.ComponentModel.DataAnnotations;

namespace SafeVault_Security_Project.Models
{
    public class UpdateProfileRequest
    {
        [Required]
        [StringLength(100)]
        [RegularExpression(@"^[a-zA-Z\s]+$")]
        public string FullName { get; set; } = string.Empty;
    }
}