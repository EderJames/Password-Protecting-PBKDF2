using System.Security.Cryptography;
using System.Text;

namespace Password.Protecting.PBKDF2
{
    public class PBKDF2PasswordHasher
    {
        private readonly string _pepper;

        private const int KeySize = 64;
        private const int Iterations = 350000;

        public PBKDF2PasswordHasher(string pepper)
        {
            if (string.IsNullOrWhiteSpace(pepper))
            {
                throw new ArgumentException("O valor do pepper não pode ser nulo ou vazio.", nameof(pepper));
            }
            _pepper = pepper;
        }

        public string Hash(string password, byte[] salt)
        {
            byte[] passwordWithPepper = Encoding.UTF8.GetBytes($"{password}{_pepper}");

            var hash =
                Rfc2898DeriveBytes.Pbkdf2(
                    passwordWithPepper,
                    salt,
                    Iterations,
                    HashAlgorithmName.SHA512,
                    KeySize);

            return Convert.ToBase64String(hash);
        }

        public bool VerifyHash(string plainText, string hash, byte[] salt)
        {
            byte[] storedHash = Convert.FromBase64String(hash);

            byte[] passwordWithPepper = Encoding.UTF8.GetBytes($"{plainText}{_pepper}");

            var hashToCompare = Rfc2898DeriveBytes.Pbkdf2(
                passwordWithPepper,
                salt,
                Iterations,
                HashAlgorithmName.SHA512,
                KeySize);

            return CryptographicOperations.FixedTimeEquals(storedHash, hashToCompare);
        }
    }
}
