package com.hemycare.api.identity.domain;

import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

public final class NewPasswordPolicy {
    private static final int MIN_LENGTH = 15;
    private static final int MAX_LENGTH = 72;
    private static final Set<String> BLOCKLIST = Set.of(
            "correcthorsebatterystaple", "thisismypassword", "thisisapassword", "mysecretpassword",
            "mynewpassword", "trustnoone", "opensesame", "changeme", "administrator", "defaultpassword",
            "password", "passw0rd", "p@ssword", "p@ssw0rd", "passwordpassword", "passwordqwerty",
            "passwordletmein", "qwerty", "qwertyuiop", "qwertyuiopasdfgh", "qwertyuiopasdfghjkl",
            "qwertyuiopasdfghjklzxcvbnm", "abcdefghijklmnopqrstuvwxyz", "asdfghjkl", "iloveyou",
            "iloveyouforever", "iloveyousomuch", "letmein", "welcome", "welcomehome", "hemycare",
            "admin", "adminadmin", "secret", "secretpassword", "passwordadmin", "passwordchange",
            "passwordispassword", "mypassword", "mypasswordis", "mypasswordispassword", "passwordis",
            "passwordprotected", "passwordabc", "abc", "abcdef", "abcdefgh", "abcdefghi", "abcdefghij",
            "qwertyuiopasdfg", "qwertyuiopasdfghjk", "asdfghjklzxcvbnm", "qwertyuiopqwerty",
            "qwertyasdfghzxcvbn", "qazwsxedcrfvtgb", "zaqwsxcderfv", "qaz2wsx3edc4rfv",
            "letmeinplease", "whatever", "sunshine", "princess", "superman", "football", "dragon",
            "monkey", "baseball", "computer", "internet", "michael", "jesus", "jesuschrist",
            "iloveyoubaby", "iloveyoualways", "iloveyouiloveyou", "ilovemymother", "ilovemyfamily",
            "minhasenhae", "senhapadrao", "senhaforte", "senhasenha", "brasil", "euamovoce",
            "hemycarepassword", "senhasegura", "minhasenha", "minhasenhasecreta", "senha", "euteamo");
    private static final Pattern REPEATED = Pattern.compile("(?s)(.{1,24})\\1+");
    private static final Set<String> SEQUENCES = Set.of(
            "1234567890", "0987654321", "abcdefghijklmnopqrstuvwxyz", "qwertyuiopasdfghjklzxcvbnm",
            "1q2w3e4r5t6y7u8i9o0p", "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p", "qazwsxedcrfvtgbyhnujmiklop");

    private NewPasswordPolicy() {
    }

    public static boolean accepts(String password) {
        // Keep the upper bound compatible with the existing login request.
        if (password == null || password.length() > MAX_LENGTH
                || password.codePointCount(0, password.length()) < MIN_LENGTH) {
            return false;
        }
        String normalized = password.toLowerCase(Locale.ROOT).replaceAll("[\\s._-]", "");
        String base = normalized.replaceAll("^[0-9!@#$%]+|[0-9!@#$%]+$", "");
        if (password.isBlank() || BLOCKLIST.contains(base) || REPEATED.matcher(password).matches()) {
            return false;
        }
        return normalized.length() < MIN_LENGTH || SEQUENCES.stream()
                .noneMatch(sequence -> sequence.repeat(2 + MAX_LENGTH / sequence.length()).contains(normalized));
    }
}
