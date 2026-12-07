using Microsoft.Data.Sqlite;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using System.Text;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
builder.Services.AddRazorPages();

builder.Services
    .AddAuthentication(
        JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters =
            new TokenValidationParameters
            {
                ValidateIssuer = true,
                ValidateAudience = true,
                ValidateLifetime = true,
                ValidateIssuerSigningKey = true,

                ValidIssuer =
                    builder.Configuration["Jwt:Issuer"], // In a real project, secrets should not be accessible in source control. Use a secret manager or environment variables instead.

                ValidAudience =
                    builder.Configuration["Jwt:Audience"],  // In a real project, secrets should not be accessible in source control. Use a secret manager or environment variables instead.

                IssuerSigningKey =
                    new SymmetricSecurityKey(
                        Encoding.UTF8.GetBytes(
                            builder.Configuration["Jwt:Key"]!))  // In a real project, secrets should not be accessible in source control. Use a secret manager or environment variables instead.
            };

        options.Events = new JwtBearerEvents
        {
            OnMessageReceived = context =>
            {
                context.Token =
                    context.Request.Cookies["AuthToken"];

                return Task.CompletedTask;
            }
        };
    });

var app = builder.Build();

// Create database on startup
try
{
    using var connection = new SqliteConnection("Data Source=capstone.db");
    connection.Open();

    var sqlPath = Path.Combine(
        Directory.GetCurrentDirectory(),
        "wwwroot",
        "sql",
        "database.sql");

    var sql = File.ReadAllText(sqlPath);

    using var command = connection.CreateCommand();
    command.CommandText = sql;
    command.ExecuteNonQuery();
}
catch (Exception ex)
{
    Console.WriteLine(ex.Message);
}

// Configure the HTTP request pipeline.
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
    // The default HSTS value is 30 days. You may want to change this for production scenarios, see https://aka.ms/aspnetcore-hsts.
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();
app.MapStaticAssets();
app.MapRazorPages()
   .WithStaticAssets();
app.Run();
