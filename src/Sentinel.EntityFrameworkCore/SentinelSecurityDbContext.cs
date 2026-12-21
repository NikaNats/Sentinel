// NpgsqlOptionsExtension is a provider-internal API; the provider version is pinned by the central package lock.
#pragma warning disable EF1001

using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql.EntityFrameworkCore.PostgreSQL.Infrastructure.Internal;
using Sentinel.EntityFrameworkCore.Migrations.Locking;
using Sentinel.EntityFrameworkCore.Models;

namespace Sentinel.EntityFrameworkCore;

/// <summary>
///     Entity Framework context for Sentinel security caches.
/// </summary>
public sealed class SentinelSecurityDbContext(DbContextOptions<SentinelSecurityDbContext> options) : DbContext(options)
{
    public DbSet<JtiReplayCacheEntry> JtiReplayCache { get; set; } = null!;
    public DbSet<DpopNonceEntry> DpopNonceStore { get; set; } = null!;
    public DbSet<SessionBlacklistEntry> SessionBlacklist { get; set; } = null!;
    public DbSet<SubjectRevocationEntry> SubjectRevocations { get; set; } = null!;

    protected override void OnConfiguring(DbContextOptionsBuilder optionsBuilder)
    {
        ArgumentNullException.ThrowIfNull(optionsBuilder);
        base.OnConfiguring(optionsBuilder);

        // Hold one advisory lock for the whole migration run so concurrent instances cannot
        // apply the same migration twice (see SentinelNpgsqlHistoryRepository).
        if (optionsBuilder.Options.FindExtension<NpgsqlOptionsExtension>() is not null)
        {
            optionsBuilder.ReplaceService<IHistoryRepository, SentinelNpgsqlHistoryRepository>();
        }
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.HasDefaultSchema("security_cache");

        // JTI Replay Cache entity configuration
        modelBuilder.Entity<JtiReplayCacheEntry>()
            .HasKey(e => e.Jti);

        modelBuilder.Entity<JtiReplayCacheEntry>()
            .Property(e => e.CreatedAt)
            .ValueGeneratedOnAdd();

        modelBuilder.Entity<JtiReplayCacheEntry>()
            .HasIndex(e => e.ExpiresAt);

        // DPoP Nonce Store entity configuration (thumbprint is unique key, one nonce per client at a time)
        modelBuilder.Entity<DpopNonceEntry>()
            .HasKey(e => e.Thumbprint);

        modelBuilder.Entity<DpopNonceEntry>()
            .Property(e => e.CreatedAt)
            .ValueGeneratedOnAdd();

        modelBuilder.Entity<DpopNonceEntry>()
            .HasIndex(e => e.ExpiresAt);

        // Session Blacklist entity configuration
        modelBuilder.Entity<SessionBlacklistEntry>()
            .HasKey(e => e.SessionId);

        modelBuilder.Entity<SessionBlacklistEntry>()
            .Property(e => e.CreatedAt)
            .ValueGeneratedOnAdd();

        modelBuilder.Entity<SessionBlacklistEntry>()
            .HasIndex(e => e.ExpiresAt);

        // Subject revocation ("tokens issued before") entity configuration
        modelBuilder.Entity<SubjectRevocationEntry>()
            .HasKey(e => e.SubjectHash);

        modelBuilder.Entity<SubjectRevocationEntry>()
            .HasIndex(e => e.ExpiresAt);
    }
}
