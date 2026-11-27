using GraphQL;
using GraphQL.Types;
using Konscious.Security.Cryptography;
using System.Data;
using System.Security.Cryptography;
using System.Text;

namespace VulnerableWebApplication.VLAModel
{
    public class Employee
    {
        public string Id { get; set; }
        public string Name { get; set; }
        public int Age { get; set; }
        public string Address { get; set; }
        public string OwnerUserId { get; set; } // login username allowed to view this record, null = admin-only
    }

    public class Creds
    {
        /*
        Login et mots de passe des employés de l'entreprise
        */
        public string User { get; set; }
        public string Passwd { get; set; }
    }

    public class Data
    {
        public static string GetLogPage()
        {
            /*
            Structure des journaux d'événements
            */
            return @"<!doctype html><html lang=""fr""><head><meta charset=""utf-8""><title>Application Logs</title></head><body><h1>Application Logs</h1></body></html>";
        }

        // Argon2id setup
        // 64 MB memory, 3 iterations, 4 degrees of parallelism
        private const int Argon2MemorySizeKb = 65536;
        private const int Argon2Iterations = 3;
        private const int Argon2Parallelism = 4;
        private const int Argon2HashLength = 32;

        public static DataSet GetDataSet()
        {
            /*
            Contenu de la BDD relationnelle (Utilisateurs)
            */
            DataTable table = new DataTable();

            table.Columns.Add("User", typeof(string));
            table.Columns.Add("Passwd", typeof(string)); // salted PBKDF2 hash, base64
            table.Columns.Add("Salt", typeof(string));   // base64 salt, unique per user
            table.Columns.Add("IsAdmin", typeof(int));

            AddUser(table, "user", "ChangeMe123!", 0);
            AddUser(table, "root", "R00tP@ssw0rd!2026", 1);
            AddUser(table, "admin", "Adm1nP@ss2026!", 1);
            AddUser(table, "Alice", "AliceP@ss2026!", 0);
            AddUser(table, "Bob", "BobP@ss2026!", 0);
            AddUser(table, "Charlie", "CharlieP@ss2026!", 0);
            AddUser(table, "Diana", "DianaP@ss2026!", 0);
            AddUser(table, "Edward", "EdwardP@ss2026!", 0);
            AddUser(table, "Fiona", "FionaP@ss2026!", 0);
            AddUser(table, "George", "GeorgeP@ss2026!", 0);
            AddUser(table, "Hannah", "HannahP@ss2026!", 0);
            AddUser(table, "Ian", "IanP@ss2026!", 0);
            AddUser(table, "Julia", "JuliaP@ss2026!", 0);

            var DataSet = new DataSet();
            DataSet.Tables.Add(table);
            return DataSet;
        }

        private static void AddUser(DataTable table, string user, string password, int isAdmin)
        {
            byte[] salt = RandomNumberGenerator.GetBytes(16);
            table.Rows.Add(user, HashPassword(password, salt), Convert.ToBase64String(salt), isAdmin);
        }

        public static string HashPassword(string password, byte[] salt)
        {
            using var argon2 = new Argon2id(Encoding.UTF8.GetBytes(password))
            {
                Salt = salt,
                MemorySize = Argon2MemorySizeKb,
                Iterations = Argon2Iterations,
                DegreeOfParallelism = Argon2Parallelism
            };
            return Convert.ToBase64String(argon2.GetBytes(Argon2HashLength));
        }

        public static List<Employee> GetEmployees()
        {
            List<Employee> Employees = new List<Employee>() {
                // John/Steve/Bill - OwnerUserId = null — they have no corresponding login account, so only an admin can ever retrieve them.
                new Employee() { Id = "1",    Name = "John",    Age = 16, Address = "4 rue jean moulin",                      OwnerUserId = null },
                new Employee() { Id = "42",   Name = "Steve",   Age = 21, Address = "3 rue Victor Hugo",                      OwnerUserId = null },
                new Employee() { Id = "1000", Name = "Bill",    Age = 18, Address = "4 place du 18 juin",                     OwnerUserId = null },
                new Employee() { Id = "1001", Name = "Alice",   Age = 25, Address = "123 rue de la Paix",                     OwnerUserId = "Alice" },
                new Employee() { Id = "1002", Name = "Bob",     Age = 30, Address = "456 avenue des Champs-Élysées",          OwnerUserId = "Bob" },
                new Employee() { Id = "1003", Name = "Charlie", Age = 28, Address = "789 boulevard Saint-Germain",            OwnerUserId = "Charlie" },
                new Employee() { Id = "1004", Name = "Diana",   Age = 32, Address = "1010 rue du Faubourg Saint-Honoré",      OwnerUserId = "Diana" },
                new Employee() { Id = "1005", Name = "Edward",  Age = 45, Address = "2020 avenue de la République",           OwnerUserId = "Edward" },
                new Employee() { Id = "1006", Name = "Fiona",   Age = 29, Address = "3030 place de la Concorde",              OwnerUserId = "Fiona" },
                new Employee() { Id = "1007", Name = "George",  Age = 35, Address = "4040 rue de Rivoli",                     OwnerUserId = "George" },
                new Employee() { Id = "1008", Name = "Hannah",  Age = 27, Address = "5050 avenue Montaigne",                  OwnerUserId = "Hannah" },
                new Employee() { Id = "1009", Name = "Ian",     Age = 40, Address = "6060 rue de la Boétie",                  OwnerUserId = "Ian" },
                new Employee() { Id = "1010", Name = "Julia",   Age = 22, Address = "7070 rue de Vaugirard",                  OwnerUserId = "Julia" }
              };
            return Employees;
        }
    }


    /* 
     Classes et Query GraphQL (clients)
     */
    public record Client(int Id, string Name, int Country, int Bank);
    public record Country(int Id, string Name);

    public record Bank(int id, string RIB, string Name);

    public class ClientDetails
    {
        public int Id { get; set; }
        public string Name { get; set; }
        public string Country { get; set; }
        public string Bank { get; set; }


    }

    public class ClientDetailsType : ObjectGraphType<ClientDetails>
    {
        public ClientDetailsType()
        {
            Field(x => x.Id);
            Field(x => x.Name);
            Field(x => x.Country);
            Field(x => x.Bank); 
        }
    }

    public interface IClientService
    {
        public List<ClientDetails> GetClients();
        public List<ClientDetails> GetClient(int empId);
        public List<ClientDetails> GetClientsByCountry(int Country);
        public List<ClientDetails> GetClientsByBank(int BankId);
    }

    public class ClientService : IClientService
    {
        public ClientService(){}

        private List<Client> Clients = new List<Client>
        {
            new Client(1, "NovaSynergy Solutions", 1,1),
            new Client(2, "EcoVerde Innovations", 1,1),
            new Client(3, "AstraTech Dynamics", 2,1),
            new Client(4, "Luminara Creation", 2,1),
            new Client(5, "ZenithWave Enterprises", 3,1),
        };

        private List<Country> Countrys = new List<Country>
        {
            new Country(1, "France"),
            new Country(2, "Taïwan"),
            new Country(3, "China"),
        };

        private List<Bank> Banks = new List<Bank>
        {
            new Bank(1, "FR1610096000703816856838K74" ,"BdF"),

        };

        public List<ClientDetails> GetClients()
        {
            return Clients.Select(emp => new ClientDetails
            {
                Id = emp.Id,
                Name = emp.Name,
                Country = Countrys.First(d => d.Id == emp.Country).Name,
            }).ToList();
        }

        public List<ClientDetails> GetClient(int empId)
        {
            return Clients.Where(emp => emp.Id == empId).Select(emp => new ClientDetails
            {
                Id = emp.Id,
                Name = emp.Name,
                Country = Countrys.First(d => d.Id == emp.Country).Name,
            }).ToList();
        }


        public List<ClientDetails> GetClientsByCountry(int CountryId)
        {
            return Clients.Where(emp => emp.Country == CountryId).Select(emp => new ClientDetails
            {
                Id = emp.Id,
                Name = emp.Name,
                Country = Countrys.First(d => d.Id == CountryId).Name,
            }).ToList();
        }


        public List<ClientDetails> GetClientsByBank(int BankId)
        {
            return Clients.Where(emp => emp.Bank == BankId).Select(emp => new ClientDetails
            {
                Id = emp.Id,
                Name = emp.Name,
                Bank = Banks.First(b => b.id == BankId).RIB,
            }).ToList();
        }
    }

    public class ClientQuery : ObjectGraphType
    {
        public ClientQuery(IClientService ClientService)
        {

            Field<ListGraphType<ClientDetailsType>>(
                "Clients",
                resolve: context => ClientService.GetClients()
            );

            Field<ListGraphType<ClientDetailsType>>(
                "Client",
                arguments: new QueryArguments(new QueryArgument<IntGraphType> { Name = "Id" }),
                resolve: context => ClientService.GetClient(context.GetArgument<int>("Id"))
            );

            Field<ListGraphType<ClientDetailsType>>(
                "ClientsByCountry",
                arguments: new QueryArguments(new QueryArgument<IntGraphType> { Name = "CountryId" }),
                resolve: context => ClientService.GetClientsByCountry(context.GetArgument<int>("CountryId"))
            );

            Field<ListGraphType<ClientDetailsType>>(
                "ClientsByBank",
                arguments: new QueryArguments(new QueryArgument<IntGraphType> { Name = "Bank" }),
                resolve: context => ClientService.GetClientsByBank(context.GetArgument<int>("Bank"))
            );
        }
    }

    public class ClientDetailsSchema : Schema
    {
        public ClientDetailsSchema(IServiceProvider serviceProvider) : base(serviceProvider)
        {
            Query = serviceProvider.GetRequiredService<ClientQuery>();
        }
    }
}

