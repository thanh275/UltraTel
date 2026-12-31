import 'bound_attachment.dart' show bindAttachment;
import 'bound_conference.dart' show bindConference;
import 'bound_directory.dart' show bindDirectory;
import 'bound_library.dart' show bindLibrary;
import 'bound_team.dart' show bindTeam;
import 'feature_scope.dart' show FeatureAccess, FeatureSources;
import 'pane.dart'
    show DirectoryPort, AttachmentPort, LibraryPort, TeamPort, ConferencePort;

T? bindFeature<T extends Object>(FeatureAccess access, FeatureSources sources) {
  try {
    return access.project<T>(access.session, () {
      if (T == DirectoryPort) {
        final handler = sources.directoryPort;
        return handler == null ? null : bindDirectory(access, handler) as T;
      }
      if (T == AttachmentPort) {
        final handler = sources.attachmentPort;
        return handler == null ? null : bindAttachment(access, handler) as T;
      }
      if (T == LibraryPort) {
        final handler = sources.libraryPort;
        return handler == null ? null : bindLibrary(access, handler) as T;
      }
      if (T == TeamPort) {
        final handler = sources.teamPort;
        return handler == null ? null : bindTeam(access, handler) as T;
      }
      if (T == ConferencePort) {
        final handler = sources.conferencePort;
        return handler == null ? null : bindConference(access, handler) as T;
      }
      return null;
    });
  } catch (_) {
    return null;
  }
}
