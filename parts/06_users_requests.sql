-- =====================================================================
-- SRMS - Secure Student Records Management System
-- Part 6: Users, role requests and Confidential release copies
-- Owner: Mariam Mohamed
-- Course sections: user procedures, role request handling, Confidential
--                  release copies
-- =====================================================================
-- Put your statements below, in the order they run in the install script.
-- No passwords or connection strings in this file.
-- Part 6 of 6 - Users, role requests and Confidential release copies. Author: Mariam Mohamed
-- Course sections: 3.6 USERS; 4.1 RBAC; Part B role upgrade requests

CREATE OR ALTER PROCEDURE dbo.usp_SubmitRoleRequest
    @Username NVARCHAR(50),@RequestedRole NVARCHAR(20),@Reason NVARCHAR(500),@Comments NVARCHAR(500)=NULL
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @CurrentRole NVARCHAR(20);
    SELECT @CurrentRole=[Role] FROM dbo.Users WHERE Username=@Username AND IsActive=1;
    IF @CurrentRole IS NULL THROW 51018,'Unknown user.',1;
    IF @CurrentRole NOT IN (N'Student',N'TA') THROW 51019,'Only Student or TA can request a role upgrade.',1;
    IF NOT ((@CurrentRole=N'Student' AND @RequestedRole=N'TA') OR (@CurrentRole=N'TA' AND @RequestedRole=N'Instructor'))
        THROW 51020,'Requested role is not a valid upgrade.',1;
    IF NULLIF(LTRIM(RTRIM(@Reason)),N'') IS NULL THROW 51021,'A reason is required.',1;
    IF EXISTS(SELECT 1 FROM dbo.RoleRequests WHERE Username=@Username AND [Status]=N'Pending')
        THROW 51022,'You already have a pending request.',1;
    INSERT dbo.RoleRequests(Username,CurrentRole,RequestedRole,Reason,Comments)
    VALUES(@Username,@CurrentRole,@RequestedRole,@Reason,@Comments);
    SELECT SCOPE_IDENTITY() AS RequestID,N'Pending' AS [Status];
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_GetPendingRoleRequests
    @AdminUsername NVARCHAR(50)
AS
BEGIN
    SET NOCOUNT ON;
    IF NOT EXISTS
       (SELECT 1 FROM dbo.Users
        WHERE Username=@AdminUsername AND [Role]=N'Admin' AND IsActive=1)
        THROW 53710, 'Only an active Admin can view pending requests.', 1;
    SELECT RequestID,Username,CurrentRole,RequestedRole,Reason,Comments,RequestDate,[Status]
    FROM dbo.RoleRequests
    WHERE [Status]=N'Pending'
    ORDER BY RequestDate;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_ReviewRoleRequest
    @AdminUsername NVARCHAR(50),
    @RequestID INT,
    @Decision NVARCHAR(10)
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    IF NOT EXISTS (SELECT 1 FROM dbo.Users WHERE Username=@AdminUsername AND [Role]=N'Admin' AND IsActive=1)
        THROW 53301, 'Only an active Admin can review role requests.', 1;
    IF @Decision NOT IN (N'Approve',N'Deny')
        THROW 53302, 'Decision must be Approve or Deny.', 1;

    DECLARE @Username NVARCHAR(50), @RequestedRole NVARCHAR(20), @NewInstructorID INT;
    SELECT @Username=Username, @RequestedRole=RequestedRole
    FROM dbo.RoleRequests
    WHERE RequestID=@RequestID AND [Status]=N'Pending';
    IF @Username IS NULL THROW 53303, 'Pending request not found.', 1;

    BEGIN TRY
        BEGIN TRANSACTION;
        IF @Decision=N'Approve'
        BEGIN
            IF @RequestedRole=N'Instructor'
            BEGIN
                SELECT @NewInstructorID=InstructorID
                FROM dbo.Users WITH (UPDLOCK,HOLDLOCK)
                WHERE Username=@Username;
                IF @NewInstructorID IS NULL
                BEGIN
                    SELECT @NewInstructorID=ISNULL(MAX(InstructorID),500)+1
                    FROM dbo.Instructor WITH (UPDLOCK,HOLDLOCK);
                    INSERT dbo.Instructor(InstructorID,FullName,Email,ClearanceLevel)
                    VALUES(@NewInstructorID,@Username,NULL,2);
                END;
            END;

            UPDATE dbo.Users
            SET [Role]=@RequestedRole,
                ClearanceLevel=CASE WHEN @RequestedRole=N'Instructor' THEN 2 ELSE 2 END,
                InstructorID=CASE WHEN @RequestedRole=N'Instructor' THEN @NewInstructorID ELSE InstructorID END
            WHERE Username=@Username;
            UPDATE dbo.RoleRequests
            SET [Status]=N'Approved', ReviewedBy=@AdminUsername, ReviewDate=SYSDATETIME()
            WHERE RequestID=@RequestID AND [Status]=N'Pending';
        END
        ELSE
        BEGIN
            UPDATE dbo.RoleRequests
            SET [Status]=N'Denied', ReviewedBy=@AdminUsername, ReviewDate=SYSDATETIME()
            WHERE RequestID=@RequestID AND [Status]=N'Pending';
        END;
        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        IF @@TRANCOUNT>0 ROLLBACK TRANSACTION;
        THROW;
    END CATCH;

    SELECT RequestID,[Status] FROM dbo.RoleRequests WHERE RequestID=@RequestID;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_GetOwnRoleRequests
    @Username NVARCHAR(50)
AS
BEGIN
    SET NOCOUNT ON;

    IF NOT EXISTS
    (
        SELECT 1 FROM dbo.Users
        WHERE Username=@Username AND IsActive=1
          AND [Role] IN (N'Student',N'TA')
    )
        THROW 54401, 'Only an active Student or TA can view their own role requests.', 1;

    SELECT RequestID,CurrentRole,RequestedRole,Reason,Comments,RequestDate,[Status],ReviewDate
    FROM dbo.RoleRequests
    WHERE Username=@Username
    ORDER BY RequestDate DESC,RequestID DESC;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_AdminUpdateAccount
    @AdminUsername NVARCHAR(50),
    @TargetUsername NVARCHAR(50),
    @NewUsername NVARCHAR(50),
    @NewFullName NVARCHAR(100),
    @NewPassword NVARCHAR(200),
    @NewRole NVARCHAR(20),
    @StudentID INT,
    @InstructorID INT,
    @IsActive BIT
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    IF NOT EXISTS (SELECT 1 FROM dbo.Users WHERE Username=@AdminUsername AND [Role]=N'Admin' AND IsActive=1)
        THROW 54103, 'Only an active Admin can edit accounts.', 1;

    SET @NewUsername=NULLIF(LTRIM(RTRIM(@NewUsername)),N'');
    SET @NewFullName=NULLIF(LTRIM(RTRIM(@NewFullName)),N'');
    IF @NewUsername IS NULL OR @NewFullName IS NULL
        THROW 54104, 'Username and full name are required.', 1;
    IF @NewRole NOT IN (N'Admin',N'Instructor',N'TA',N'Student',N'Guest')
        THROW 54105, 'Select a valid account role.', 1;
    IF @NewPassword IS NOT NULL AND LEN(@NewPassword)<8
        THROW 54106, 'New password must contain at least 8 characters.', 1;
    IF NOT EXISTS (SELECT 1 FROM dbo.Users WHERE Username=@TargetUsername)
        THROW 54107, 'Account was not found.', 1;
    IF @NewUsername=@TargetUsername SET @NewUsername=@TargetUsername;
    IF @NewUsername<>@TargetUsername AND EXISTS (SELECT 1 FROM dbo.Users WHERE Username=@NewUsername)
        THROW 54108, 'That username is already in use.', 1;

    IF @NewRole=N'Student'
    BEGIN
        IF @StudentID IS NULL OR NOT EXISTS (SELECT 1 FROM dbo.Student WHERE StudentID=@StudentID)
            THROW 54109, 'Choose an existing Student ID.', 1;
        IF EXISTS (SELECT 1 FROM dbo.Users WHERE StudentID=@StudentID AND IsActive=1 AND Username<>@TargetUsername)
            THROW 54110, 'That Student ID is already linked to another active account.', 1;
        SET @InstructorID=NULL;
    END
    ELSE IF @NewRole=N'Instructor'
    BEGIN
        IF @InstructorID IS NULL OR NOT EXISTS (SELECT 1 FROM dbo.Instructor WHERE InstructorID=@InstructorID)
            THROW 54111, 'Choose an existing Instructor ID.', 1;
        IF EXISTS (SELECT 1 FROM dbo.Users WHERE InstructorID=@InstructorID AND IsActive=1 AND Username<>@TargetUsername)
            THROW 54112, 'That Instructor ID is already linked to another active account.', 1;
        SET @StudentID=NULL;
    END
    ELSE
    BEGIN
        SET @StudentID=NULL;
        SET @InstructorID=NULL;
    END;

    IF @TargetUsername=@AdminUsername AND (@NewRole<>N'Admin' OR @IsActive=0)
        THROW 54113, 'You cannot remove your own Admin access in this screen.', 1;
    IF EXISTS (SELECT 1 FROM dbo.Users WHERE Username=@TargetUsername AND [Role]=N'Admin' AND IsActive=1)
       AND (@NewRole<>N'Admin' OR @IsActive=0)
       AND NOT EXISTS (SELECT 1 FROM dbo.Users WHERE [Role]=N'Admin' AND IsActive=1 AND Username<>@TargetUsername)
        THROW 54114, 'Keep at least one active Admin account.', 1;

    DECLARE @OldSalt VARBINARY(16),@OldEncryptedHash VARBINARY(MAX),@NewSalt VARBINARY(16),@NewEncryptedHash VARBINARY(MAX);
    DECLARE @ClearanceLevel INT=CASE @NewRole WHEN N'Admin' THEN 2 WHEN N'Instructor' THEN 2 WHEN N'TA' THEN 2 WHEN N'Student' THEN 1 ELSE 0 END;
    SELECT @OldSalt=PasswordSalt,@OldEncryptedHash=PasswordHash_Encrypted
    FROM dbo.Users WHERE Username=@TargetUsername;

    BEGIN TRY
        BEGIN TRANSACTION;
        OPEN SYMMETRIC KEY SRMS_AES_Key DECRYPTION BY CERTIFICATE SRMS_Certificate;

        SET @NewSalt=@OldSalt;
        SET @NewEncryptedHash=@OldEncryptedHash;
        IF @NewPassword IS NOT NULL
        BEGIN
            SET @NewSalt=CRYPT_GEN_RANDOM(16);
            SET @NewEncryptedHash=EncryptByKey(Key_GUID(N'SRMS_AES_Key'),
                HASHBYTES('SHA2_256',CONVERT(VARBINARY(MAX),@NewPassword)+@NewSalt));
        END;

        IF @NewUsername<>@TargetUsername
        BEGIN
            INSERT dbo.Users(Username,PasswordSalt,[Role],ClearanceLevel,StudentID,InstructorID,IsActive,Username_Encrypted,PasswordHash_Encrypted)
            VALUES(@NewUsername,@NewSalt,@NewRole,@ClearanceLevel,@StudentID,@InstructorID,@IsActive,
                   EncryptByKey(Key_GUID(N'SRMS_AES_Key'),CONVERT(NVARCHAR(50),@NewUsername)),@NewEncryptedHash);

            IF EXISTS (SELECT 1 FROM dbo.UserProfiles WHERE Username=@TargetUsername)
                INSERT dbo.UserProfiles(Username,FullName,Email,Phone_Encrypted,DOB,Department)
                SELECT @NewUsername,@NewFullName,Email,Phone_Encrypted,DOB,Department
                FROM dbo.UserProfiles WHERE Username=@TargetUsername;
            ELSE
                INSERT dbo.UserProfiles(Username,FullName) VALUES(@NewUsername,@NewFullName);

            UPDATE dbo.Users SET IsActive=0 WHERE Username=@TargetUsername;
        END
        ELSE
        BEGIN
            UPDATE dbo.Users
            SET [Role]=@NewRole,ClearanceLevel=@ClearanceLevel,StudentID=@StudentID,InstructorID=@InstructorID,
                IsActive=@IsActive,PasswordSalt=@NewSalt,PasswordHash_Encrypted=@NewEncryptedHash,
                Username_Encrypted=EncryptByKey(Key_GUID(N'SRMS_AES_Key'),CONVERT(NVARCHAR(50),@NewUsername))
            WHERE Username=@TargetUsername;

            UPDATE dbo.UserProfiles SET FullName=@NewFullName,UpdatedAt=SYSDATETIME()
            WHERE Username=@TargetUsername;
            IF @@ROWCOUNT=0
                INSERT dbo.UserProfiles(Username,FullName) VALUES(@TargetUsername,@NewFullName);
        END;

        IF @NewRole=N'TA' AND @NewUsername<>@TargetUsername
            UPDATE dbo.CourseAssignments SET TAUsername=@NewUsername WHERE TAUsername=@TargetUsername;
        ELSE IF @NewRole<>N'TA'
            UPDATE dbo.CourseAssignments SET TAUsername=NULL WHERE TAUsername=@TargetUsername;

        IF @NewRole=N'Student'
            UPDATE dbo.Student SET FullName=@NewFullName WHERE StudentID=@StudentID;
        IF @NewRole=N'Instructor'
            UPDATE dbo.Instructor SET FullName=@NewFullName WHERE InstructorID=@InstructorID;

        CLOSE SYMMETRIC KEY SRMS_AES_Key;
        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        IF @@TRANCOUNT>0 ROLLBACK TRANSACTION;
        IF EXISTS (SELECT 1 FROM sys.openkeys WHERE key_name=N'SRMS_AES_Key')
            CLOSE SYMMETRIC KEY SRMS_AES_Key;
        THROW;
    END CATCH;

    SELECT Username,[Role],ClearanceLevel,StudentID,InstructorID,IsActive
    FROM dbo.Users WHERE Username=@NewUsername;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_AdminUpdateUserRole
    @AdminUsername NVARCHAR(50),
    @TargetUsername NVARCHAR(50),
    @NewRole NVARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    IF NOT EXISTS (SELECT 1 FROM dbo.Users WHERE Username=@AdminUsername AND [Role]=N'Admin' AND IsActive=1)
        THROW 53310, 'Only an active Admin can change user roles.', 1;
    IF @NewRole NOT IN (N'Admin',N'Instructor',N'TA',N'Student',N'Guest')
        THROW 53311, 'Invalid role.', 1;
    IF NOT EXISTS (SELECT 1 FROM dbo.Users WHERE Username=@TargetUsername AND IsActive=1)
        THROW 53312, 'Target user does not exist or is inactive.', 1;

    DECLARE @NewInstructorID INT=NULL;
    BEGIN TRY
        BEGIN TRANSACTION;
        IF @NewRole=N'Instructor'
        BEGIN
            SELECT @NewInstructorID=InstructorID
            FROM dbo.Users WITH (UPDLOCK,HOLDLOCK) WHERE Username=@TargetUsername;
            IF @NewInstructorID IS NULL
            BEGIN
                SELECT @NewInstructorID=ISNULL(MAX(InstructorID),500)+1
                FROM dbo.Instructor WITH (UPDLOCK,HOLDLOCK);
                INSERT dbo.Instructor(InstructorID,FullName,Email,ClearanceLevel)
                VALUES(@NewInstructorID,@TargetUsername,NULL,2);
            END;
        END;
        UPDATE dbo.Users
        SET [Role]=@NewRole,
            ClearanceLevel=CASE @NewRole WHEN N'Admin' THEN 2 WHEN N'Instructor' THEN 2
                WHEN N'TA' THEN 2 WHEN N'Student' THEN 1 ELSE 0 END,
            InstructorID=CASE WHEN @NewRole=N'Instructor' THEN @NewInstructorID ELSE InstructorID END
        WHERE Username=@TargetUsername;
        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        IF @@TRANCOUNT>0 ROLLBACK TRANSACTION;
        THROW;
    END CATCH;
    SELECT Username,[Role],ClearanceLevel,InstructorID
    FROM dbo.Users WHERE Username=@TargetUsername;
END;
GO

CREATE OR ALTER PROCEDURE dbo.usp_AdminDeleteUser
    @AdminUsername NVARCHAR(50),
    @TargetUsername NVARCHAR(50)
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    IF NOT EXISTS
    (
        SELECT 1 FROM dbo.Users
        WHERE Username=@AdminUsername AND [Role]=N'Admin' AND IsActive=1
    )
        THROW 54201, 'Only an active Admin can delete accounts.', 1;
    IF @TargetUsername=@AdminUsername
        THROW 54202, 'You cannot delete your own signed-in account.', 1;
    IF NOT EXISTS (SELECT 1 FROM dbo.Users WHERE Username=@TargetUsername)
        THROW 54203, 'The selected account does not exist.', 1;
    IF EXISTS
       (SELECT 1 FROM dbo.Users WHERE Username=@TargetUsername AND [Role]=N'Admin' AND IsActive=1)
       AND NOT EXISTS
       (SELECT 1 FROM dbo.Users WHERE [Role]=N'Admin' AND IsActive=1 AND Username<>@TargetUsername)
        THROW 54204, 'Keep at least one active Admin account.', 1;

    BEGIN TRY
        BEGIN TRANSACTION;
        DELETE FROM dbo.RoleRequests WHERE Username=@TargetUsername;
        UPDATE dbo.CourseAssignments SET TAUsername=NULL WHERE TAUsername=@TargetUsername;
        DELETE FROM dbo.UserProfiles WHERE Username=@TargetUsername;
        DELETE FROM dbo.Users WHERE Username=@TargetUsername;
        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        IF @@TRANCOUNT>0 ROLLBACK TRANSACTION;
        THROW;
    END CATCH;
END;
GO

/* 9. Demo data links and the Confidential release copies */
/* Link the seeded instructor application account to the actual Instructor row. */
UPDATE dbo.Users
SET InstructorID=501
WHERE Username=N'instructor1' AND InstructorID IS NULL;
GO
/* Ensure a TA assignment references a real application account. */
IF NOT EXISTS
(
    SELECT 1 FROM sys.foreign_keys
    WHERE name=N'FK_CourseAssignments_TAUser'
      AND parent_object_id=OBJECT_ID(N'dbo.CourseAssignments')
)
BEGIN
    ALTER TABLE dbo.CourseAssignments
    ADD CONSTRAINT FK_CourseAssignments_TAUser
        FOREIGN KEY(TAUsername) REFERENCES dbo.Users(Username);
END;
GO
/* Seed the student-only Confidential release copy for existing attendance rows. */
INSERT dbo.StudentAttendanceRelease(AttendanceID,StudentID,CourseID,Status,DateRecorded,ClassificationLevel)
SELECT A.AttendanceID,A.StudentID,A.CourseID,A.Status,A.DateRecorded,1
FROM dbo.Attendance A
WHERE NOT EXISTS(SELECT 1 FROM dbo.StudentAttendanceRelease R WHERE R.AttendanceID=A.AttendanceID);
GO
/* Populate the controlled release table for grades already marked published. */
DECLARE @GradeToPublish INT;
DECLARE publish_cursor CURSOR LOCAL FAST_FORWARD FOR
    SELECT G.GradeID FROM dbo.Grades G WHERE G.IsPublished=1
      AND NOT EXISTS(SELECT 1 FROM dbo.PublishedGrades P WHERE P.GradeID=G.GradeID);
OPEN publish_cursor;
FETCH NEXT FROM publish_cursor INTO @GradeToPublish;
WHILE @@FETCH_STATUS=0
BEGIN
    EXEC dbo.usp_PublishGrade @Username=N'instructor1',@GradeID=@GradeToPublish;
    FETCH NEXT FROM publish_cursor INTO @GradeToPublish;
END;
CLOSE publish_cursor;
DEALLOCATE publish_cursor;
GO
