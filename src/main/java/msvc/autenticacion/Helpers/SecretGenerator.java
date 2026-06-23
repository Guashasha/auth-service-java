package msvc.autenticacion.Helpers;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public class SecretGenerator {

    private static final SecureRandom secureRandom = new SecureRandom();

    private static final String UPPERCASE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private static final String LOWERCASE = "abcdefghijklmnopqrstuvwxyz";
    private static final String SPECIAL = "!@#$%^&*()_-+=[]{}|;:,.<>?";
    private static final String DIGITS = "0123456789";

    private static final int MIN_UPPER = 3;
    private static final int MIN_LOWER = 3;
    private static final int MIN_SPECIAL = 3;
    private static final int MIN_DIGITS = 3;
    private static final int LENGTH = 32;

    public static String generateSecureRandomSecret() {
        List<Character> passwordChars = new ArrayList<>();

        addRandomChars(passwordChars, UPPERCASE, MIN_UPPER);
        addRandomChars(passwordChars, LOWERCASE, MIN_LOWER);
        addRandomChars(passwordChars, SPECIAL, MIN_SPECIAL);
        addRandomChars(passwordChars, DIGITS, MIN_DIGITS);

        int remainingChars = LENGTH - passwordChars.size();
        String allChars = UPPERCASE + LOWERCASE + SPECIAL + DIGITS;
        addRandomChars(passwordChars, allChars, remainingChars);

        Collections.shuffle(passwordChars, secureRandom);

        StringBuilder password = new StringBuilder();
        for (char c : passwordChars) {
            password.append(c);
        }

        return password.toString();
    }

    private static void addRandomChars(
        List<Character> list,
        String charSet,
        int count
    ) {
        if (count <= 0) return;
        for (int i = 0; i < count; i++) {
            int randomIndex = secureRandom.nextInt(charSet.length());
            list.add(charSet.charAt(randomIndex));
        }
    }
}
