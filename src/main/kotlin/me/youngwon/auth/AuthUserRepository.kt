package me.youngwon.auth

import org.springframework.dao.DuplicateKeyException
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.stereotype.Repository
import org.springframework.transaction.annotation.Transactional

@Repository
class AuthUserRepository(private val jdbc: JdbcTemplate, private val properties: AuthProperties) {
    @Transactional
    fun registerGoogleUser(subject: String, email: String): Set<String> {
        if (updateLogin(subject, email) == 0) {
            val created = try {
                jdbc.update("INSERT INTO auth_users (google_sub, email) VALUES (?, ?)", subject, email)
                true
            } catch (_: DuplicateKeyException) {
                // Another login registered this subject while this transaction was inserting it.
                false
            }
            if (created) {
                check(jdbc.update(
                    """
                    INSERT INTO auth_user_roles (user_id, role_id)
                    SELECT u.id, r.id FROM auth_users u CROSS JOIN auth_roles r
                    WHERE u.google_sub = ? AND r.name = 'USER'
                    """.trimIndent(), subject,
                ) == 1) { "The default USER role is missing." }
            } else {
                updateLogin(subject, email)
            }
        }
        if (properties.adminGoogleSubject.isNotEmpty() && subject == properties.adminGoogleSubject) {
            jdbc.update(
                """
                INSERT INTO auth_user_roles (user_id, role_id)
                SELECT u.id, r.id FROM auth_users u CROSS JOIN auth_roles r
                WHERE u.google_sub = ? AND r.name = 'ADMIN'
                  AND NOT EXISTS (
                    SELECT 1 FROM auth_user_roles ur WHERE ur.user_id = u.id AND ur.role_id = r.id
                  )
                """.trimIndent(), subject,
            )
        }
        return rolesFor(subject)
    }

    private fun updateLogin(subject: String, email: String): Int = jdbc.update(
        "UPDATE auth_users SET email = ?, last_login_at = SYSTIMESTAMP WHERE google_sub = ?",
        email, subject,
    )

    fun rolesFor(subject: String): Set<String> = jdbc.queryForList(
        """
        SELECT r.name FROM auth_users u
        JOIN auth_user_roles ur ON ur.user_id = u.id
        JOIN auth_roles r ON r.id = ur.role_id
        WHERE u.google_sub = ?
        """.trimIndent(), String::class.java, subject,
    ).toSet()
}
