package com.sentinel;

import java.util.regex.Pattern;

/**
 * Strict literal IPv4 / IPv6 validator without DNS resolution.
 * Prevents malformed or prompt-injected values from reaching firewall tool commands.
 */
public final class IpValidator {

    private static final Pattern IPV4_PATTERN = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$"
    );

    private static final Pattern IPV6_ALLOWED_CHARS = Pattern.compile("^[0-9a-fA-F:]+$");

    private IpValidator() {
    }

    public static boolean isValid(String ipAddress) {
        if (ipAddress == null) {
            return false;
        }
        String candidate = ipAddress.trim();
        if (candidate.isEmpty() || candidate.length() > 45) {
            return false;
        }
        if (IPV4_PATTERN.matcher(candidate).matches()) {
            return true;
        }
        return isValidIpv6(candidate);
    }

    private static boolean isValidIpv6(String candidate) {
        if (!candidate.contains(":") || !IPV6_ALLOWED_CHARS.matcher(candidate).matches()) {
            return false;
        }
        int doubleColonIndex = candidate.indexOf("::");
        if (doubleColonIndex != -1) {
            // Only one "::" compression marker is allowed
            if (candidate.indexOf("::", doubleColonIndex + 2) != -1) {
                return false;
            }
            if (candidate.equals("::")) {
                return true;
            }
            String left = candidate.substring(0, doubleColonIndex);
            String right = candidate.substring(doubleColonIndex + 2);
            if (left.startsWith(":") || left.endsWith(":") || right.startsWith(":") || right.endsWith(":")) {
                return false;
            }
            String[] leftGroups = left.isEmpty() ? new String[0] : left.split(":", -1);
            String[] rightGroups = right.isEmpty() ? new String[0] : right.split(":", -1);
            int totalGroups = leftGroups.length + rightGroups.length;
            if (totalGroups >= 8) {
                return false;
            }
            return allValidHextets(leftGroups) && allValidHextets(rightGroups);
        }

        if (candidate.startsWith(":") || candidate.endsWith(":")) {
            return false;
        }
        String[] groups = candidate.split(":", -1);
        return groups.length == 8 && allValidHextets(groups);
    }

    private static boolean allValidHextets(String[] groups) {
        for (String group : groups) {
            if (group.isEmpty() || group.length() > 4) {
                return false;
            }
        }
        return true;
    }
}
