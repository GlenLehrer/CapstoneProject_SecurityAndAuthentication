using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace CapstoneProject_SecurityAndAuthentication.Helpers;

public static class InputValidator
{
    public static bool IsValidUsername(string username)
    {
        if (string.IsNullOrWhiteSpace(username))
            return false;

        if (username.Length < 3 || username.Length > 50)
            return false;

        foreach (char c in username)
        {
            if (!char.IsLetterOrDigit(c))
                return false;
        }

        return true;
    }

    public static bool IsValidEmail(string email)
    {
        if (string.IsNullOrWhiteSpace(email))
            return false;

        if (!email.Contains('@'))
            return false;

        if (!email.Contains('.'))
            return false;

        foreach (char c in email)
        {
            bool allowed =
                char.IsLetterOrDigit(c) ||
                c == '@' ||
                c == '.' ||
                c == '_' ||
                c == '-';

            if (!allowed)
                return false;
        }

        return true;
    }

    public static (bool, string) IsValidPassword(string password)
    {
        if (string.IsNullOrWhiteSpace(password))
            return (false, "Not a valid password");

        if (password.Length < 8 || password.Length > 50)
            return (false, "Password must be between 8 and 50 characters."); ;

        bool hasUpper = false;
        bool hasLower = false;
        bool hasDigit = false;

        foreach (char c in password)
        {
            if (char.IsUpper(c))
                hasUpper = true;
            else if (char.IsLower(c))
                hasLower = true;
            else if (char.IsDigit(c))
                hasDigit = true;
            else if (c != '!' &&
                     c != '@' &&
                     c != '#' &&
                     c != '$' &&
                     c != '_' &&
                     c != '-')
            {
                return (false, "Password only permits alphanumeric characters or: !, @, $, #, -, _"); ;
            }
        }

        if(!hasUpper)
        {
            return (false, "Password must contain at least one uppercase letter.");
        }
        if(!hasLower)
        {
            return (false, "Password must contain at least one lowercase letter.");
        }
        if(!hasDigit)
        {
            return (false, "Password must contain at least one digit.");
        }
        return (true, "");
    }
}
