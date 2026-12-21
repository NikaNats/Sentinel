using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Sentinel.EntityFrameworkCore.Migrations
{
    /// <inheritdoc />
    public partial class AddSubjectRevocation : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "subject_revocation",
                schema: "security_cache",
                columns: table => new
                {
                    id = table.Column<string>(type: "text", nullable: false),
                    revoked_before = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    expires_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_subject_revocation", x => x.id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_subject_revocation_expires_at",
                schema: "security_cache",
                table: "subject_revocation",
                column: "expires_at");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "subject_revocation",
                schema: "security_cache");
        }
    }
}
