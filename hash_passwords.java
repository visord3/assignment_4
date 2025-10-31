import java.sql.*;
import org.mindrot.jbcrypt.BCrypt;

public class hash_passwords {
    public static void main(String[] args) {
        String url = "jdbc:sqlite:db.sqlite3";
        
        try (Connection conn = DriverManager.getConnection(url)) {
            // First, let's see current passwords
            System.out.println("BEFORE - Current passwords:");
            PreparedStatement selectStmt = conn.prepareStatement("SELECT id, username, password FROM user");
            ResultSet rs = selectStmt.executeQuery();
            while (rs.next()) {
                System.out.println("ID: " + rs.getInt("id") + ", Username: " + rs.getString("username") + ", Password: " + rs.getString("password"));
            }
            
            System.out.println("\nHashing passwords...");
            
            // Hash each password
            selectStmt = conn.prepareStatement("SELECT id, password FROM user WHERE password NOT LIKE '$2a$%'");
            rs = selectStmt.executeQuery();
            
            PreparedStatement updateStmt = conn.prepareStatement("UPDATE user SET password = ? WHERE id = ?");
            
            while (rs.next()) {
                int id = rs.getInt("id");
                String plaintext = rs.getString("password");
                String hashed = BCrypt.hashpw(plaintext, BCrypt.gensalt());
                
                updateStmt.setString(1, hashed);
                updateStmt.setInt(2, id);
                updateStmt.executeUpdate();
                
                System.out.println("Hashed password for user ID: " + id);
            }
            
            System.out.println("\nAFTER - Updated passwords:");
            selectStmt = conn.prepareStatement("SELECT id, username, SUBSTR(password, 1, 20) || '...' as password_preview FROM user");
            rs = selectStmt.executeQuery();
            while (rs.next()) {
                System.out.println("ID: " + rs.getInt("id") + ", Username: " + rs.getString("username") + ", Password: " + rs.getString("password_preview"));
            }
            
            System.out.println("\nPassword hashing completed successfully!");
            
        } catch (SQLException e) {
            System.err.println("Error: " + e.getMessage());
        }
    }
}
