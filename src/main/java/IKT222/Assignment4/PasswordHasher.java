package IKT222.Assignment4;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import org.mindrot.jbcrypt.BCrypt;

public class PasswordHasher {
    private static final String CONNECTION_URL = "jdbc:sqlite:db.sqlite3";
    
    public static void main(String[] args) {
        try (Connection database = DriverManager.getConnection(CONNECTION_URL)) {
            hashExistingPasswords(database);
            System.out.println("Password hashing completed successfully!");
        } catch (SQLException e) {
            System.err.println("Error hashing passwords: " + e.getMessage());
        }
    }
    
    private static void hashExistingPasswords(Connection database) throws SQLException {
        // First, show current plaintext passwords
        System.out.println("BEFORE - Current passwords:");
        String showQuery = "SELECT id, username, password FROM user";
        try (PreparedStatement showStmt = database.prepareStatement(showQuery)) {
            ResultSet results = showStmt.executeQuery();
            while (results.next()) {
                System.out.println("ID: " + results.getInt("id") + 
                                 ", Username: " + results.getString("username") + 
                                 ", Password: " + results.getString("password"));
            }
        }
        
        System.out.println("\nHashing passwords...");
        
        // Get all users with plaintext passwords (not already hashed)
        String selectQuery = "SELECT id, username, password FROM user WHERE password NOT LIKE '$2a$%'";
        String updateQuery = "UPDATE user SET password = ? WHERE id = ?";
        
        try (PreparedStatement selectStmt = database.prepareStatement(selectQuery);
             PreparedStatement updateStmt = database.prepareStatement(updateQuery)) {
            
            ResultSet results = selectStmt.executeQuery();
            while (results.next()) {
                int userId = results.getInt("id");
                String username = results.getString("username");
                String plaintextPassword = results.getString("password");
                
                // Hash the password using bcrypt
                String hashedPassword = BCrypt.hashpw(plaintextPassword, BCrypt.gensalt());
                
                // Update the user record with hashed password
                updateStmt.setString(1, hashedPassword);
                updateStmt.setInt(2, userId);
                updateStmt.executeUpdate();
                
                System.out.println("Hashed password for user: " + username + " (ID: " + userId + ")");
            }
        }
        
        // Show updated passwords
        System.out.println("\nAFTER - Updated passwords:");
        try (PreparedStatement showStmt = database.prepareStatement("SELECT id, username, SUBSTR(password, 1, 20) || '...' as password_preview FROM user")) {
            ResultSet results = showStmt.executeQuery();
            while (results.next()) {
                System.out.println("ID: " + results.getInt("id") + 
                                 ", Username: " + results.getString("username") + 
                                 ", Password: " + results.getString("password_preview"));
            }
        }
    }
}
