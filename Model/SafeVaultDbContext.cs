using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace SafeVault_Security_Project.Models
{
    public class SafeVaultDbContext : IdentityDbContext<User>
    {
        public SafeVaultDbContext(DbContextOptions<SafeVaultDbContext> options)
            : base(options) { }

        public DbSet<User> SafeVaultUsers { get; set; }

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);

            // Unique constraint on email — prevents duplicate accounts
            modelBuilder.Entity<User>()
                .HasIndex(u => u.Email)
                .IsUnique();

            // Enforce active status default
            modelBuilder.Entity<User>()
                .Property(u => u.IsActive)
                .HasDefaultValue(true);
        }
    }
}