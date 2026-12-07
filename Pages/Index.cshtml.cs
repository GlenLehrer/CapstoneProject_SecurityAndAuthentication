using BCrypt.Net;
using CapstoneProject_SecurityAndAuthentication.Helpers;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Data.Sqlite;
using Microsoft.IdentityModel.Tokens;
using System.Security.Claims;
using System.Text;

namespace CapstoneProject_SecurityAndAuthentication.Pages
{
    public class IndexModel : PageModel
    {

        [BindProperty]
        public string Username { get; set; }

        [BindProperty]
        public string Email { get; set; }

        [BindProperty]
        public string Password { get; set; }

        [BindProperty]
        public string Role { get; set; }


        [BindProperty]
        public string LoginUsername { get; set; }

        [BindProperty]
        public string LoginPassword { get; set; }

        [BindProperty]
        public string SearchText { get; set; }

        public string FoundUsername { get; set; }

        public string FoundEmail { get; set; }

        private readonly IConfiguration _configuration;

        public IndexModel(IConfiguration configuration)
        {
            _configuration = configuration;
        }

        private string JwtToken = "";

        public void OnGet()
        {
            if (User.Identity?.IsAuthenticated == true)
            {
                TempData["Success"] =
                    $"Logged in as {User.Identity.Name}";
            }
        }

        public IActionResult OnPostRegister()
        {
            if (!InputValidator.IsValidUsername(Username))
            {
                TempData["Error"] = "Invalid Username.";
                return Page();
            }

            if (!InputValidator.IsValidEmail(Email))
            {
                TempData["Error"] = "Invalid Email.";
                return Page();
            }

            (bool isPasswordValid, string passwordErrorMessage) = InputValidator.IsValidPassword(Password); 
            if(!isPasswordValid)
            {
                TempData["Error"] = passwordErrorMessage;
                return Page();
            }

            using var connection =
                new SqliteConnection("Data Source=capstone.db");

            connection.Open();

            var checkCommand = connection.CreateCommand();

            checkCommand.CommandText =
                @"SELECT COUNT(*)
                  FROM Users
                  WHERE Username = $username
                  OR Email = $email";

            checkCommand.Parameters.AddWithValue(
                "$username", Username);

            checkCommand.Parameters.AddWithValue(
                "$email", Email);

            long userCount =
                (long)checkCommand.ExecuteScalar();

            if (userCount > 0)
            {
                TempData["Error"] = "Username or Email already exists.";

                return Page();
            }

            string passwordHash =
                BCrypt.Net.BCrypt.HashPassword(
                Password);

            var insertcommand = connection.CreateCommand();

            insertcommand.CommandText =
                @"INSERT INTO Users
                    (Username, Email, PasswordHash, Role)
                    VALUES
                    ($username, $email, $passwordHash, $role)";

            insertcommand.Parameters.AddWithValue(
                "$username", Username);

            insertcommand.Parameters.AddWithValue(
                "$email", Email);

            insertcommand.Parameters.AddWithValue(
                "$passwordHash", passwordHash);

            insertcommand.Parameters.AddWithValue(
                "$role", Role ?? "User");

            insertcommand.ExecuteNonQuery();

            Logout();
            TempData["Success"] = "Successfully created account!";
            return RedirectToPage();
        }
        public IActionResult OnPostLogin()
        {
            if (!InputValidator.IsValidUsername(LoginUsername))
            {
                TempData["Error"] = "Invalid Login.";
                return Page();
            }

            using var connection =
                new SqliteConnection("Data Source=capstone.db");

            connection.Open();

            var command = connection.CreateCommand();

            command.CommandText =
                @"SELECT Id,
                         Username,
                         PasswordHash,
                         Role
                  FROM Users
                  WHERE Username = $username";

            command.Parameters.AddWithValue(
                "$username", LoginUsername);

            using var reader =
                    command.ExecuteReader();

            if (!reader.Read())
            {
                TempData["Error"] =
                    "Invalid login.";

                return Page();
            }

            int userId =
                Convert.ToInt32(
                    reader["Id"]);

            string username =
                reader["Username"].ToString() ?? "";

            string passwordHash =
                reader["PasswordHash"].ToString() ?? "";

            string role =
                reader["Role"].ToString() ?? "User";

            bool validPassword =
                BCrypt.Net.BCrypt.Verify(
                    LoginPassword,
                    passwordHash);

            if (!validPassword)
            {
                TempData["Error"] =
                    "Invalid login.";

                return Page();
            }
         
            JwtToken = JwtHelper.GenerateToken(
                    userId,
                    username,
                    role,
                    _configuration);

            // Remove any existing auth cookie
            Response.Cookies.Delete("AuthToken");

            // Issue a new JWT
            Response.Cookies.Append(
                "AuthToken",
                JwtToken,
                new CookieOptions
                {
                    HttpOnly = true,
                    Secure = true,
                    SameSite = SameSiteMode.Strict,
                    Expires = DateTimeOffset.UtcNow.AddHours(1)
                });

            return RedirectToPage();
        }
        public IActionResult OnPostLogout()
        {
            Logout();
            return RedirectToPage();
        }

        public void Logout()
        {
            Response.Cookies.Delete("AuthToken");
        }


        public IActionResult OnPostSearch()
        {
            if (!User.IsInRole("Admin"))
            {
                TempData["Error"] =
                    "Access denied. Administrator privileges required.";

                return Page();
            }

            if (!InputValidator.IsValidUsername(SearchText) && !InputValidator.IsValidEmail(SearchText))
            {
                TempData["Error"] = "Invalid Search.";
                return Page();
            }

            using var connection =
                new SqliteConnection("Data Source=capstone.db");

            connection.Open();

            var command = connection.CreateCommand();

            command.CommandText =
                @"SELECT Username, Email
                    FROM Users
                    WHERE Username = $search
                    OR Email = $search";

            command.Parameters.AddWithValue(
                "$search", SearchText);

            using var reader =
                command.ExecuteReader();

            while (reader.Read())
            {
                FoundUsername =
                    reader["Username"].ToString() ?? "";

                FoundEmail =
                    reader["Email"].ToString() ?? "";
            }

            if (!string.IsNullOrWhiteSpace(FoundUsername) && !string.IsNullOrWhiteSpace(FoundEmail))
            {
                TempData["Success"] = "User found.";
            }
            else
            {
                TempData["Error"] = "User or email not found.";
            }

            return Page();
        }
    }

    }
