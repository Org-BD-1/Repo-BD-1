import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.KeySpec;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;

public class VulnerableService {

    // 1. Hardcoded Credentials (CWE-798)
    private static final String DB_PASSWORD = "SuperSecretPassword123!";

    // 2. SQL Injection (CWE-89)
    public void getUserByEmail(String userEmail) throws SQLException {
        Connection conn = DriverManager.getConnection("jdbc:mysql://localhost:3306/app", "admin", DB_PASSWORD);
        Statement stmt = conn.createStatement();
        String query = "SELECT id, name FROM users WHERE email = '" + userEmail + "'";
        ResultSet rs = stmt.executeQuery(query);
        while (rs.next()) {
            System.out.println("User: " + rs.getString("name"));
        }
    }

    // 3. Path Traversal (CWE-22)
    public String readUserFile(String fileName) throws IOException {
        File file = new File("/var/app/uploads/" + fileName);
        try (BufferedReader br = new BufferedReader(new FileReader(file))) {
            return br.readLine();
        }
    }

    // 4. Command Injection (CWE-78)
    public void pingHost(String host) throws IOException {
        Runtime.getRuntime().exec("ping -c 1 " + host);
    }

    // 5. Weak Cryptographic Hash (CWE-328) & XXE (CWE-611)
    public byte[] hashAndParse(String password, String xmlPath) throws Exception {
        byte[] salt = new byte[16];
        SecureRandom.getInstanceStrong().nextBytes(salt);
        KeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 100000, 256);
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        byte[] digest = factory.generateSecret(spec).getEncoded();

        // XML External Entity (XXE) vulnerability
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        DocumentBuilder db = dbf.newDocumentBuilder();
        Document doc = db.parse(new File(xmlPath));

        return digest;
    }
}
